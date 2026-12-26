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
  import Skeleton from '#lib/components/Skeleton.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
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
  let ask = $state<{ kind: AskChoice } | null>(null);
  let requests = $state<MyRequestsCard | null>(null);

  // Only the latest read lands; a refresh that fails keeps what is shown.
  let reads = 0;
  async function load(ws: string | null) {
    const read = ++reads;
    if (!ws) return;
    const { data: body, error: err } = await portalApi.GET('/api/v1/portal/access', { params: { query: { workspace_id: ws } } });
    if (read !== reads) return;
    error = err ? extractError(err, m.portal_my_access_err()) : '';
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
      return cap == null ? [] : [`${LIMIT_NAMES[metric](currency)}: ${limitAmount(metric, cap, currency)}`];
    });
  });
</script>

{#snippet line(label: string, text: string)}
  <p class="text-sm wrap-break-word"><span class="text-(--text-secondary)">{label}</span> <span class="text-(--text-primary)">{text}</span></p>
{/snippet}

{#snippet offered(title: string, items: Items, id: string)}
  <section class="px-6 py-4 space-y-1" data-testid="access-{id}">
    <h3 class="text-sm font-medium text-(--text-primary)">{title}</h3>
    {@render line(m.portal_my_access_have(), items.granted.map(itemText).join(', ') || m.portal_my_access_nothing())}
    {#if items.missing?.length}
      {@render line(m.portal_my_access_missing(), items.missing.map(itemText).join(', '))}
    {/if}
  </section>
{/snippet}

{#snippet trusted(title: string, items: Trusted, command: 'skills' | 'mcp')}
  <section class="px-6 py-4 space-y-1" data-testid="access-{command}">
    <h3 class="text-sm font-medium text-(--text-primary)">{title}</h3>
    {@render line(m.portal_my_access_have(), items.approved.join(', ') || m.portal_my_access_nothing())}
    {#if items.mode === 'open'}
      {@render line(m.portal_my_access_alone(), m.portal_my_access_open())}
    {:else if items.mode === 'guided'}
      <p class="text-sm text-(--text-primary)"><span class="text-(--text-secondary)">{m.portal_my_access_alone()}</span> {m.portal_my_access_guided()} <code class="font-mono text-xs">ssai {command} trust &lt;name&gt;</code></p>
    {:else}
      <p class="text-xs text-(--text-secondary)">{m.portal_my_access_locked()}</p>
    {/if}
  </section>
{/snippet}

<Page title={m.nav_portal_my_access()} subtitle={m.portal_my_access_desc()}>
  {#snippet actions()}
    {#if workspaceId}<button type="button" onclick={() => (ask = { kind: 'model' })} class="btn-primary">{m.portal_ask_title()}</button>{/if}
  {/snippet}
  <MyRequestsCard bind:this={requests} />
  {#if !workspaceId}
    <EmptyState title={m.nav_portal_my_access()} body={m.portal_my_access_no_ws()} />
  {:else}
    {#if error}<FormError message={error} />{/if}
    {#if access}
      <div class="card divide-y divide-(--border)">
        <h2 class="px-6 py-4 text-sm font-semibold text-(--text-primary)">{m.portal_my_access_in({ workspace: access.workspace_name })}</h2>
        {@render offered(m.portal_my_access_models(), access.models, 'model')}
        {@render offered(m.portal_my_access_mcp(), access.mcp_servers, 'mcp_server')}
        {@render offered(m.portal_my_access_clients(), access.clients, 'client')}
        {@render trusted(m.portal_my_access_skills(), access.skills, 'skills')}
        {@render trusted(m.portal_my_access_local_mcp(), access.local_mcp, 'mcp')}
        <section class="px-6 py-4 space-y-1" data-testid="access-network">
          <h3 class="text-sm font-medium text-(--text-primary)">{m.portal_my_access_network()}</h3>
          {@render line(m.portal_my_access_have(), [m.portal_my_access_network_ws(), ...access.network.offered].join(', '))}
          {#if access.network.own_profiles}
            {@render line(m.portal_my_access_alone(), access.network.own_profiles_shown ? m.portal_my_access_network_shown() : m.portal_my_access_network_own())}
          {/if}
        </section>
        <section class="px-6 py-4 space-y-1" data-testid="access-keys">
          <h3 class="text-sm font-medium text-(--text-primary)">{m.nav_portal_api_keys()}</h3>
          {#if access.personal_keys}
            <p class="text-sm text-(--text-primary)">
              <span class="text-(--text-secondary)">{m.portal_my_access_alone()}</span> {m.portal_my_access_keys_own()}
              <a href={pthref(params.slug, '/portal/keys')} class="text-xs text-(--accent) hover:underline">{m.portal_my_access_keys_link()}</a>
            </p>
          {:else}
            {@render line(m.portal_my_access_have(), m.portal_my_access_keys_none())}
          {/if}
        </section>
        <section class="px-6 py-4 space-y-1" data-testid="access-limits">
          <h3 class="text-sm font-medium text-(--text-primary)">{m.portal_my_access_limits()}</h3>
          {@render line(m.portal_my_access_have(), limits.join(' · ') || m.portal_my_access_no_limit())}
        </section>
      </div>
    {:else if !error}
      <div class="card p-6"><Skeleton variant="card" /></div>
    {/if}
    <AskForm {ask} {workspaceId} onclose={() => (ask = null)} onsent={() => void requests?.load(true)} />
  {/if}
</Page>
