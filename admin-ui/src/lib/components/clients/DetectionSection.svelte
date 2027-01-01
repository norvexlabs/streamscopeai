<script lang="ts">
  import AppEditModal from '#lib/components/clients/AppEditModal.svelte';
  import FilterInput from '#lib/components/FilterInput.svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import FilterBar from '#lib/components/filter/FilterBar.svelte';
  import FilterField from '#lib/components/filter/FilterField.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode, fetchAllPages } from '#lib/api-helpers.js';
  import { ask } from '#lib/ask.svelte.js';
  import type { AppInfo } from '#lib/api-types.js';
  import { appForUserAgent, appMatches } from '#lib/clientApps.js';
  import { usePeriodicLoad } from '#lib/hooks.svelte.js';
  import { m } from '#lib/paraglide/messages.js';
  import { pageAddress } from '#lib/tabs.js';
  import { toast } from '#lib/toast.svelte.js';
  import { goto } from '$app/navigation';

  interface Props { activate?: boolean; }
  let { activate = true }: Props = $props();

  let apps = $state<AppInfo[] | null>(null);
  let loadError = $state('');
  let search = $state('');
  let editing = $state<{ app?: AppInfo; userAgent?: string } | null>(null);

  const shown = $derived((apps ?? []).filter((app) => appMatches(app, search)));

  // Only the latest read lands.
  let gen = 0;
  async function load() {
    const mine = ++gen;
    try {
      const items = await fetchAllPages<AppInfo>((offset, limit) =>
        adminApi.GET('/api/v1/admin/apps', { params: { query: { offset, limit } } }));
      if (mine !== gen) return;
      apps = items.sort((a, b) => (a.name || a.id).localeCompare(b.name || b.id));
      loadError = '';
    } catch (e) {
      if (mine === gen) loadError = extractError(e);
    }
  }
  usePeriodicLoad(load);

  // The links of a request's details: change this app, or name this User-Agent.
  let linkRead = false;
  $effect(() => {
    if (!activate || !apps || linkRead) return;
    linkRead = true;
    const url = pageAddress();
    const id = url.searchParams.get('edit_app');
    const userAgent = url.searchParams.get('add_ua');
    if (!id && !userAgent) return;
    const app = id ? apps.find((a) => a.id === id) : appForUserAgent(apps, userAgent ?? '');
    if (app) editing = { app };
    else if (userAgent) editing = { userAgent };
    url.searchParams.delete('add_ua');
    url.searchParams.delete('edit_app');
    void goto(url, { replace: true, reset: false });
  });

  function report(title: string, err: unknown) {
    toast.error(title, { body: extractError(err), code: extractErrorCode(err) ?? undefined });
  }

  async function remove(app: AppInfo) {
    const name = app.name || app.id;
    if (!(await ask({ title: m.app_reg_delete_title(), message: m.app_reg_delete_body({ name }), confirmLabel: m.common_delete(), destructive: true }))) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/apps/{id}', { params: { path: { id: app.id } } });
    if (error) report(m.app_reg_delete_failed({ name }), error);
    else toast.success(m.app_reg_deleted());
    await load();
  }

  async function resetBuiltins() {
    if (!(await ask({ title: m.app_reg_reset_title(), message: m.app_reg_reset_body(), confirmLabel: m.common_reset(), destructive: true }))) return;
    const { error } = await adminApi.POST('/api/v1/admin/apps/actions/reset');
    if (error) report(m.app_reg_reset_failed(), error);
    else toast.success(m.app_reg_reset_done());
    await load();
  }
</script>

{#snippet patterns(kind: string, list: string[] | undefined)}
  {#if list?.length}
    <span class="max-w-full truncate" title={list.join('\n')}><span class="text-(--text-tertiary)">{kind}</span> <span class="font-mono">{list.join(' · ')}</span></span>
  {/if}
{/snippet}

<div class="mb-3 flex flex-wrap items-start justify-between gap-3">
  <p class="max-w-3xl grow basis-80 text-sm text-(--text-secondary)">{m.app_reg_intro()}</p>
  <div class="flex shrink-0 items-center gap-2">
    <button type="button" class="btn-secondary" onclick={resetBuiltins}>{m.app_reg_reset_button()}</button>
    <button type="button" class="btn-primary" onclick={() => (editing = {})}>{m.app_reg_add()}</button>
  </div>
</div>

<FilterBar class="mb-3">
  <FilterField label={m.app_reg_search()} class="min-w-50 flex-1">
    <FilterInput bind:value={search} placeholder={m.app_reg_search()} />
  </FilterField>
</FilterBar>

<ListCard
  loading={!apps}
  error={loadError}
  errorTitle={m.app_reg_err_load()}
  onretry={() => void load()}
  empty={shown.length === 0}
  emptyTitle={search.trim() ? m.app_reg_none_match() : m.app_reg_none()}
  emptyBody={search.trim() ? undefined : m.app_reg_empty()}
>
  {#each shown as app (app.id)}
    {const name = $derived(app.name || app.id)}
    <ListRow testid="app-row" {name} code={app.id} description={app.description} onopen={() => (editing = { app })}>
      {#snippet badges()}{#if app.builtin}<TagBadge>{m.common_built_in()}</TagBadge>{/if}{/snippet}
      {#snippet about()}
        <p class="mt-0.5 flex flex-wrap gap-x-4 text-xs text-(--text-secondary)">
          {@render patterns(/* i18n-ok: the header's name */ 'User-Agent', app.ua_patterns)}
          {@render patterns(/* i18n-ok: the header's name */ 'Referer', app.referer_patterns)}
          {@render patterns(m.app_reg_prompt_word(), app.prompt_patterns)}
        </p>
      {/snippet}
      {#snippet actions()}
        <RowMenu {name} actions={[
          { label: m.common_edit(), run: () => (editing = { app }) },
          { label: m.common_delete(), run: () => void remove(app), danger: true },
        ]} />
      {/snippet}
    </ListRow>
  {/each}
</ListCard>

{#if editing}
  <AppEditModal
    app={editing.app}
    userAgent={editing.userAgent}
    onclose={() => (editing = null)}
    onsaved={() => { editing = null; void load(); }}
  />
{/if}
