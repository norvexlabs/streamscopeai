<script lang="ts">
  // Portal — My access: in the header workspace, what the person has, what
  // they do on their own, and what they ask for. `ssai access` prints the same
  // answer. What the workspace does not have is named only when the gateway
  // names it; otherwise the page says the same thing whatever is missing.
  import { portalApi } from '#lib/portal-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { onRefresh } from '#lib/hooks.svelte.js';
  import { LIMIT_NAMES, limitAmount, type LimitMetric } from '#lib/portalAccess.js';
  import type { AskKind } from '#lib/portalAsk.js';
  import { portalScope, resolvePortalWorkspace } from '#lib/scope.svelte.js';
  import { pthref } from '#lib/tenant.js';
  import { m } from '#lib/paraglide/messages.js';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import Page from '#lib/components/page/Page.svelte';
  import AskForm from '#lib/components/portal/AskForm.svelte';
  import type { components } from '#lib/generated/api-types.js';
  import type { PageProps } from './$types';

  type Access = components['schemas']['PortalAccess'];
  type Item = components['schemas']['AccessItem'];
  type Items = components['schemas']['AccessItems'];
  type Trusted = components['schemas']['TrustedItems'];

  let { data, params }: PageProps = $props();

  const workspaceId = $derived(resolvePortalWorkspace(data.portalWorkspaces ?? [], portalScope.activeWorkspace));
  let access = $state<Access | null>(null);
  let error = $state('');
  let ask = $state<{ kind: AskKind; name?: string } | null>(null);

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

  const MODELS = 5;
  function named(item: Item): string {
    if (item.models.length === 0) return item.name;
    const names = item.models.slice(0, MODELS).join(', ');
    const more = item.model_count - Math.min(MODELS, item.models.length);
    return `${item.name} (${more > 0 ? m.portal_my_access_more({ names, count: more }) : names})`;
  }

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

{#snippet askButton(kind: AskKind, what: string)}
  <button type="button" onclick={() => (ask = { kind })} aria-label={`${m.portal_my_access_ask()}: ${what}`} class="text-xs text-(--accent) hover:underline shrink-0">{m.portal_my_access_ask()}</button>
{/snippet}

{#snippet offered(title: string, items: Items, kind: AskKind)}
  <section class="px-6 py-4 flex items-start justify-between gap-4" data-testid="access-{kind}">
    <div class="min-w-0 space-y-1">
      <h2 class="text-sm font-semibold text-(--text-primary)">{title}</h2>
      {@render line(m.portal_my_access_have(), items.granted.map(named).join(', ') || m.portal_my_access_nothing())}
      {#if items.missing === null || items.missing === undefined}
        <p class="text-xs text-(--text-secondary)">{m.portal_my_access_unnamed()}</p>
      {:else if items.missing.length > 0}
        <p class="text-sm text-(--text-secondary)" id="missing-{kind}">{m.portal_my_access_missing()}</p>
        <ul class="text-sm space-y-0.5 pl-4" aria-labelledby="missing-{kind}">
          <!-- By position: two servers, or two clients, can have one name. -->
          {#each items.missing as item, i (i)}
            <li class="wrap-break-word">
              <span class="text-(--text-primary)">{named(item)}</span>
              {#if item.description}<span class="text-xs text-(--text-secondary)">{item.description}</span>{/if}
              <button type="button" onclick={() => (ask = { kind, name: item.name })} aria-label={m.portal_my_access_ask_named({ name: item.name })} class="text-xs text-(--accent) hover:underline">{m.portal_my_access_ask()}</button>
            </li>
          {/each}
        </ul>
      {/if}
    </div>
    {@render askButton(kind, title)}
  </section>
{/snippet}

{#snippet trusted(title: string, items: Trusted, command: 'skills' | 'mcp', noun: 'skill' | 'mcp')}
  <section class="px-6 py-4 space-y-1" data-testid="access-{command}">
    <h2 class="text-sm font-semibold text-(--text-primary)">{title}</h2>
    {@render line(m.portal_my_access_have(), items.approved.join(', ') || m.portal_my_access_nothing())}
    {#if items.mode === 'open'}
      {@render line(m.portal_my_access_alone(), m.portal_my_access_open())}
    {:else if items.mode === 'guided'}
      <p class="text-sm text-(--text-primary)"><span class="text-(--text-secondary)">{m.portal_my_access_alone()}</span> {m.portal_my_access_guided()} <code class="font-mono text-xs">ssai {command} trust &lt;name&gt;</code></p>
    {:else}
      <p class="text-xs text-(--text-secondary)">{m.portal_my_access_locked()}</p>
    {/if}
    <p class="text-xs text-(--text-secondary)">{m.portal_my_access_from_project()} <code class="font-mono text-(--text-primary)">ssai request {noun} &lt;name&gt;</code></p>
  </section>
{/snippet}

<Page title={m.nav_portal_my_access()} subtitle={access ? m.portal_my_access_desc({ workspace: access.workspace_name }) : undefined}>
  {#if !workspaceId}
    <EmptyState title={m.nav_portal_my_access()} body={m.portal_my_access_no_ws()} />
  {:else}
    {#if error}<FormError message={error} />{/if}
    {#if access}
      <div class="card divide-y divide-(--border)">
        {@render offered(m.portal_my_access_models(), access.models, 'model')}
        {@render offered(m.portal_my_access_mcp(), access.mcp_servers, 'mcp_server')}
        {@render offered(m.portal_my_access_clients(), access.clients, 'client')}
        {@render trusted(m.portal_my_access_skills(), access.skills, 'skills', 'skill')}
        {@render trusted(m.portal_my_access_local_mcp(), access.local_mcp, 'mcp', 'mcp')}
        <section class="px-6 py-4 flex items-start justify-between gap-4" data-testid="access-network">
          <div class="min-w-0 space-y-1">
            <h2 class="text-sm font-semibold text-(--text-primary)">{m.portal_my_access_network()}</h2>
            {@render line(m.portal_my_access_have(), [m.portal_my_access_network_ws(), ...access.network.offered].join(', '))}
            {#if access.network.own_profiles}
              {@render line(m.portal_my_access_alone(), access.network.own_profiles_shown ? m.portal_my_access_network_shown() : m.portal_my_access_network_own())}
            {/if}
          </div>
          {@render askButton('network', m.portal_my_access_network())}
        </section>
        <section class="px-6 py-4 flex items-start justify-between gap-4" data-testid="access-keys">
          <div class="min-w-0 space-y-1">
            <h2 class="text-sm font-semibold text-(--text-primary)">{m.nav_portal_api_keys()}</h2>
            {#if access.personal_keys}
              <p class="text-sm text-(--text-primary)">
                <span class="text-(--text-secondary)">{m.portal_my_access_alone()}</span> {m.portal_my_access_keys_own()}
                <a href={pthref(params.slug, '/portal/keys')} class="text-xs text-(--accent) hover:underline">{m.portal_my_access_keys_link()}</a>
              </p>
            {:else}
              {@render line(m.portal_my_access_have(), m.portal_my_access_keys_none())}
            {/if}
            <p class="text-xs text-(--text-secondary)">{m.portal_note_keys()}</p>
          </div>
          {@render askButton('automation_key', m.nav_portal_api_keys())}
        </section>
        <section class="px-6 py-4 flex items-start justify-between gap-4" data-testid="access-limits">
          <div class="min-w-0 space-y-1">
            <h2 class="text-sm font-semibold text-(--text-primary)">{m.portal_my_access_limits()}</h2>
            {@render line(m.portal_my_access_have(), limits.join(' · ') || m.portal_my_access_no_limit())}
          </div>
          {@render askButton('limit', m.portal_my_access_limits())}
        </section>
      </div>
      <p class="text-xs mt-4"><a href={pthref(params.slug, '/portal/access-requests')} class="text-(--accent) hover:underline">{m.portal_my_access_requests()}</a></p>
    {:else if !error}
      <div class="card p-6"><Skeleton variant="card" /></div>
    {/if}
    <AskForm {ask} {workspaceId} onclose={() => (ask = null)} />
  {/if}
</Page>
