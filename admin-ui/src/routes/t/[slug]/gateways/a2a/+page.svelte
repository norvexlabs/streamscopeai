<script lang="ts">
  // The remote A2A agents the gateway publishes, each with its calls of the last
  // 7 days.
  import { m } from '#lib/paraglide/messages.js';
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode, fetchAllPages } from '#lib/api-helpers.js';
  import { ask } from '#lib/ask.svelte.js';
  import { drillTargetHref } from '#lib/deeplinks.js';
  import { formatCount, formatDateTime, formatDuration, formatTimeAgo } from '#lib/formatters.js';
  import type { components } from '#lib/generated/api-types.js';
  import { onRefresh, useDirtyForm } from '#lib/hooks.svelte.js';
  import { LatestRead } from '#lib/latestRead.js';
  import { scopeHref } from '#lib/tenant.js';
  import { toast } from '#lib/toast.svelte.js';
  import { onMount } from 'svelte';
  import Callout from '#lib/components/Callout.svelte';
  import Copyable from '#lib/components/Copyable.svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import RawJsonBlock from '#lib/components/RawJsonBlock.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import A2aAgentEditModal from '#lib/components/a2a/A2aAgentEditModal.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import Switch from '#lib/components/forms/Switch.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import SecretReferenceNote from '#lib/components/secrets/SecretReferenceNote.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
  import Page from '#lib/components/page/Page.svelte';
  import type { PageProps } from './$types';

  type A2aAgentRow = components['schemas']['A2aAgentRow'];

  let { params }: PageProps = $props();
  const slug = $derived(params.slug);

  let agents = $state<A2aAgentRow[]>([]);
  let loading = $state(true);
  let failure = $state('');
  let expanded = $state<Record<string, boolean>>({});
  /** The rows whose card is shown as the agent published it. */
  let rawCard = $state<Record<string, boolean>>({});

  let formOpen = $state(false);
  let editing = $state<A2aAgentRow | null>(null);

  const reads = new LatestRead();
  async function load() {
    const landed = reads.begin('agents');
    try {
      const rows = await fetchAllPages<A2aAgentRow>((offset, limit) =>
        adminApi.GET('/api/v1/admin/a2a/agents', { params: { query: { offset, limit, usage: true } } }));
      if (!landed()) return;
      agents = rows;
      failure = '';
    } catch (e: unknown) {
      if (!landed()) return;
      failure = extractError(e);
    }
    loading = false;
  }
  onMount(() => {
    void load();
  });
  onRefresh(load);

  function openForm(row: A2aAgentRow | null) {
    editing = row;
    formOpen = true;
  }

  async function toggle(row: A2aAgentRow, enabled: boolean): Promise<boolean> {
    const { error } = await adminApi.PATCH('/api/v1/admin/a2a/agents/{id}', { params: { path: { id: row.id } }, body: { enabled } });
    if (error) {
      toast.error(enabled ? m.a2a_enable_failed() : m.a2a_disable_failed(), { body: extractError(error) });
      return false;
    }
    // Shown at once: the read below can take a while, or fail.
    agents = agents.map((a) => (a.id === row.id ? { ...a, enabled } : a));
    void load();
    return true;
  }

  async function remove(row: A2aAgentRow) {
    if (!(await ask({
      title: m.a2a_delete_title(),
      message: m.a2a_delete_body({ name: row.name, path: `/a2a/${row.slug}` }),
      confirmLabel: m.common_delete(),
      destructive: true,
      requireText: row.slug,
    }))) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/a2a/agents/{id}', { params: { path: { id: row.id } } });
    if (error) {
      toast.error(m.a2a_delete_failed({ name: row.name }), { body: extractError(error) });
      return;
    }
    toast.success(m.a2a_deleted());
    await load();
  }

  let refreshingId = $state<string | null>(null);
  /** A refresh whose card gives an address on another host: the gateway's words,
   *  and the credential to enter again. */
  let moved = $state<{ row: A2aAgentRow; message: string } | null>(null);
  let movedCredential = $state('');
  const movedGuard = useDirtyForm();

  async function refreshCard(row: A2aAgentRow, credential?: string) {
    refreshingId = row.id;
    const { error } = await adminApi.POST('/api/v1/admin/a2a/agents/{id}/actions/refresh-card', {
      params: { path: { id: row.id } },
      body: { credential },
    });
    refreshingId = null;
    movedGuard.markClean();
    if (extractErrorCode(error) === 'stored_secret_reentry_required') {
      movedCredential = '';
      moved = { row, message: extractError(error) };
      return;
    }
    moved = null;
    if (error) {
      toast.error(m.a2a_refresh_failed({ name: row.name }), { body: extractError(error) });
      return;
    }
    toast.success(m.a2a_refreshed());
    await load();
  }

  const callsText = (calls: number) => (calls === 1 ? m.a2a_calls_one() : m.a2a_calls_other({ count: formatCount(calls) }));
</script>

{#snippet register()}
  <button type="button" onclick={() => openForm(null)} class="btn-primary">{m.a2a_register_agent()}</button>
{/snippet}

{#snippet figure(value: string, label: string, bad = false, title?: string)}
  <span {title} class="text-right">
    <span class="block text-sm font-medium {bad ? 'text-(--error-text)' : 'text-(--text-primary)'}">{value}</span>
    <span class="block text-xs text-(--text-tertiary)">{label}</span>
  </span>
{/snippet}

{#snippet usageFigures(row: A2aAgentRow)}
  {const u = $derived(row.usage)}
  {@render figure(formatCount(u?.calls ?? 0), `${m.common_calls()} · ${m.period_days({ days: 7 })}`)}
  {@render figure(formatCount(u?.errors ?? 0), m.common_errors(), (u?.errors ?? 0) > 0)}
  {@render figure(u?.p95_latency_ms != null ? formatDuration(u.p95_latency_ms) : '--', /* i18n-ok: the name of a percentile */ 'P95')}
  {@render figure(u?.last_used ? formatTimeAgo(u.last_used) : '--', m.common_last_used(), false, u?.last_used ? formatDateTime(u.last_used) : undefined)}
{/snippet}

{#snippet address(label: string, url: string)}
  <div class="min-w-0">
    <dt class="text-xs font-medium text-(--text-secondary)">{label}</dt>
    <dd class="mt-0.5 text-xs break-all"><Copyable value={url} /></dd>
  </div>
{/snippet}

<Page title={m.a2a_title()} actions={register}>
  {#snippet description()}
    <RichText text={m.a2a_help()} codeClass="bg-(--bg-primary) px-1.5 py-0.5 rounded-sm text-(--text-primary)" />
  {/snippet}

  <div class="space-y-4">
    {#if !failure && agents.some((a) => !a.mount_url)}
      <Callout severity="warning" title={m.a2a_no_url()} />
    {/if}
    <ListCard
      {loading}
      error={failure}
      errorTitle={m.a2a_load_failed()}
      onretry={() => void load()}
      empty={agents.length === 0}
      emptyTitle={m.a2a_none()}
      emptyBody={m.a2a_none_help()}
      label={m.a2a_title()}
    >
      {#each agents as row (row.id)}
        <ListRow
          testid="a2a-agent-row"
          name={row.name}
          code="/a2a/{row.slug}"
          description={row.description}
          off={!row.enabled}
          expanded={expanded[row.id] ?? false}
          ontoggle={() => (expanded[row.id] = !expanded[row.id])}
        >
          {#snippet figures()}
            <div class="hidden items-center gap-6 lg:flex">{@render usageFigures(row)}</div>
          {/snippet}
          {#snippet actions()}
            <Switch size="sm" label={m.mcp_enable_name({ name: row.name })} checked={row.enabled} save={(v) => toggle(row, v)} />
            <RowMenu name={row.name} busy={refreshingId === row.id ? m.a2a_refreshing() : undefined} actions={[
              { label: m.common_edit(), run: () => openForm(row) },
              { label: m.a2a_refresh(), run: () => void refreshCard(row), disabled: refreshingId === row.id },
              { label: m.common_delete(), run: () => void remove(row), danger: true },
            ]} />
          {/snippet}
          {#snippet details()}
            <div class="space-y-4">
              <!-- The figures of the row, which has no room for them on a narrow screen. -->
              <div class="flex flex-wrap gap-6 tabular-nums lg:hidden">{@render usageFigures(row)}</div>

              <!-- What an administrator hands to a user: where the agent is called,
                   and where a client discovers it. -->
              {#if row.mount_url && row.public_card_url}
                <dl class="grid grid-cols-1 gap-3 md:grid-cols-2">
                  {@render address(m.mcp_endpoint(), row.mount_url)}
                  {@render address(m.a2a_card(), row.public_card_url)}
                </dl>
              {/if}

              <p class="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-(--text-secondary)">
                <code class="font-mono break-all text-(--text-primary)">{row.agent_url}</code>
                {#if row.card.protocol_version}<span>A2A {row.card.protocol_version}</span>{/if}
                {#if row.card.version}<span>v{row.card.version}</span>{/if}
                {#if row.card.streaming}<span>{m.a2a_streaming()}</span>{/if}
                {#if row.auth_mode === 'service_account'}<span>{m.a2a_service_account()}</span>{/if}
                {#if !row.usage?.calls}
                  <span>{m.a2a_no_calls()}</span>
                {:else if row.usage.drill_down}
                  <a href={scopeHref(slug, page.url.pathname, drillTargetHref(row.usage.drill_down))} class="text-(--accent) hover:underline">{callsText(row.usage.calls)} · {m.period_days({ days: 7 })}</a>
                {:else}
                  <span>{callsText(row.usage.calls)} · {m.period_days({ days: 7 })}</span>
                {/if}
                <a href={scopeHref(slug, page.url.pathname, '/dashboard/a2a')} class="text-(--accent) hover:underline">{m.a2a_dashboard()}</a>
              </p>

              {#if row.card.skills.length > 0}
                <section>
                  <h4 class="mb-1.5 text-sm font-medium text-(--text-primary)">{m.a2a_skills()}</h4>
                  <ul class="space-y-1.5 text-xs">
                    {#each row.card.skills as skill, i (i)}
                      <li>
                        <span class="font-medium text-(--text-primary)">{skill.name}</span>
                        {#each skill.tags as tag, j (j)}{' '}<TagBadge>{tag}</TagBadge>{/each}
                        {#if skill.description}<p class="text-(--text-secondary)">{skill.description}</p>{/if}
                      </li>
                    {/each}
                  </ul>
                </section>
              {/if}

              <div class="flex flex-wrap items-center gap-3 text-xs text-(--text-secondary)">
                {#if row.card_fetched_at}
                  <span>{m.a2a_card_fetched({ date: formatDateTime(row.card_fetched_at) })} <code class="font-mono break-all">{row.card_url}</code></span>
                {/if}
                <button
                  type="button"
                  aria-expanded={rawCard[row.id] ?? false}
                  onclick={() => (rawCard[row.id] = !rawCard[row.id])}
                  class="text-(--accent) hover:underline"
                >{rawCard[row.id] ? m.a2a_card_hide() : m.a2a_card_view()}</button>
              </div>
              <!-- The card as the agent publishes it. Clients get the gateway's own
                   version of it. -->
              {#if rawCard[row.id]}<RawJsonBlock label={m.a2a_card_label()} value={row.agent_card} />{/if}
            </div>
          {/snippet}
        </ListRow>
      {/each}
    </ListCard>
  </div>
</Page>

<A2aAgentEditModal
  open={formOpen}
  {editing}
  onclose={() => (formOpen = false)}
  onsaved={() => {
    formOpen = false;
    toast.success(m.a2a_saved());
    void load();
  }}
/>

<FormModal
  open={moved !== null}
  title={m.a2a_moved()}
  form={movedGuard}
  saving={refreshingId !== null}
  saveLabel={m.a2a_moved_use()}
  saveDisabled={!movedCredential}
  saveDisabledHint={m.a2a_moved_credential_needed()}
  maxWidth="max-w-lg"
  onclose={() => (moved = null)}
  onsave={() => {
    if (moved) return refreshCard(moved.row, movedCredential);
  }}
>
  <p class="text-sm text-(--text-secondary)">{moved?.message}</p>
  <FormField label={m.mcp_web_credential()} for="moved-credential">
    <TextInput id="moved-credential" type="password" autocomplete="new-password" bind:value={movedCredential} oninput={movedGuard.markDirty} />
    <SecretReferenceNote typed={movedCredential} />
  </FormField>
</FormModal>
