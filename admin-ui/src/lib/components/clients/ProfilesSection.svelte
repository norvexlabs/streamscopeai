<script lang="ts">
  // The client profiles of the organization: what the Quickstart and the CLI write.
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode, fetchAllPages, restoredText } from '#lib/api-helpers.js';
  import { ask } from '#lib/ask.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import { LatestRead } from '#lib/latestRead.js';
  import { m } from '#lib/paraglide/messages.js';
  import { toast } from '#lib/toast.svelte.js';
  import FilterInput from '#lib/components/FilterInput.svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import FilterBar from '#lib/components/filter/FilterBar.svelte';
  import FilterField from '#lib/components/filter/FilterField.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
  import ClientProfileModal from './ClientProfileModal.svelte';

  type ClientProfile = components['schemas']['ClientProfile'];

  interface Props { activate?: boolean; }
  let { activate = true }: Props = $props();

  let profiles = $state<ClientProfile[]>([]);
  let loading = $state(true);
  let failure = $state('');
  let search = $state('');
  let source = $state<'all' | 'builtin' | 'custom'>('all');
  let editing = $state<{ profile?: ClientProfile } | null>(null);

  const reads = new LatestRead();
  async function load() {
    const landed = reads.begin(null);
    try {
      const items = await fetchAllPages<ClientProfile>((offset, limit) =>
        adminApi.GET('/api/v1/admin/client-profiles', { params: { query: { offset, limit } } }));
      if (!landed()) return;
      profiles = items;
      failure = '';
    } catch (e: unknown) {
      if (!landed()) return;
      failure = extractError(e);
    }
    loading = false;
  }

  let asked = false;
  $effect(() => {
    if (!activate || asked) return;
    asked = true;
    void load();
  });

  function report(title: string, err: unknown) {
    toast.error(title, { body: extractError(err), code: extractErrorCode(err) ?? undefined });
  }

  async function restore(p: ClientProfile) {
    if (!(await ask({ title: m.client_prof_reset_one_title(), message: m.client_prof_reset_one_body({ name: p.label }), confirmLabel: m.destinations_restore(), destructive: true }))) return;
    const { data, error } = await adminApi.POST('/api/v1/admin/client-profiles/{id}/actions/reset', { params: { path: { id: p.id } } });
    if (error) {
      report(m.client_prof_err_reset(), error);
      return;
    }
    toast.success(m.client_prof_reset({ name: data.label }));
    await load();
  }

  /** The only way back to a builtin an operator deleted: a suppressed row is
   *  filtered out of every read, so it can no longer be addressed by id. */
  async function resetBuiltins() {
    const message = [m.client_prof_reset_intro(), m.client_prof_reset_kept(), m.client_prof_reset_edits(), m.client_prof_reset_deleted()].join(' ');
    if (!(await ask({ title: m.client_prof_reset_title(), message, confirmLabel: m.client_prof_reset_title(), destructive: true }))) return;
    const { data, error } = await adminApi.POST('/api/v1/admin/client-profiles/actions/reset', {});
    if (error) {
      report(m.client_prof_err_reset(), error);
      return;
    }
    toast.success(m.client_prof_restored(), restoredText(data));
    await load();
  }

  async function remove(p: ClientProfile) {
    const message = p.seeded ? m.client_prof_delete_builtin({ name: p.label }) : m.client_prof_delete_custom({ name: p.label });
    if (!(await ask({ title: m.client_prof_delete_title(), message, confirmLabel: m.common_delete(), destructive: true }))) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/client-profiles/{id}', { params: { path: { id: p.id } } });
    if (error) report(m.client_prof_err_delete(), error);
    else toast.success(m.client_prof_deleted({ name: p.label }));
    await load();
  }

  const shown = $derived.by(() => {
    const q = search.trim().toLowerCase();
    return profiles.filter((p) =>
      (source === 'all' || (source === 'builtin') === !!p.builtin) && (!q || p.label.toLowerCase().includes(q) || p.id.includes(q)));
  });
  const builtinCount = $derived(profiles.filter((p) => p.builtin).length);
</script>

<div class="mb-3 flex flex-wrap items-start justify-between gap-3">
  <p class="max-w-3xl grow basis-80 text-sm text-(--text-secondary)">{m.client_prof_intro()}</p>
  <div class="flex shrink-0 items-center gap-2">
    <button type="button" onclick={resetBuiltins} class="btn-secondary">{m.client_prof_reset_button()}</button>
    <button type="button" onclick={() => (editing = {})} class="btn-primary">{m.client_prof_add()}</button>
  </div>
</div>

<FilterBar class="mb-3" dirty={!!search || source !== 'all'} onclear={() => { search = ''; source = 'all'; }}>
  <FilterField label={m.client_prof_search()} class="min-w-50 flex-1">
    <FilterInput bind:value={search} placeholder={m.client_prof_search()} />
  </FilterField>
  <FilterField label={m.tool_rule_filter_source()} class="min-w-36">
    <SelectInput bind:value={source}>
      <option value="all">{m.client_prof_filter_all()}</option>
      <option value="builtin">{m.common_built_in()}</option>
      <option value="custom">{m.client_prof_filter_custom()}</option>
    </SelectInput>
  </FilterField>
</FilterBar>

{#if !loading && !failure && profiles.length > 0}
  <p class="mb-2 text-xs text-(--text-tertiary)">{m.client_prof_counts({ builtin: builtinCount, edited: profiles.length - builtinCount })}</p>
{/if}

<ListCard
  {loading}
  error={failure}
  errorTitle={m.client_prof_err_load()}
  onretry={() => void load()}
  empty={shown.length === 0}
  emptyTitle={profiles.length === 0 ? m.client_prof_empty() : m.client_prof_no_match()}
  emptyBody={profiles.length === 0 ? m.client_prof_empty_body() : undefined}
>
  {#each shown as p (p.id)}
    <ListRow testid="client-profile-row" name={p.label} code={p.id} onopen={() => (editing = { profile: p })}>
      {#snippet badges()}
        {#if p.supports_llm}<TagBadge>LLM</TagBadge>{/if}
        {#if p.supports_mcp}<TagBadge>MCP</TagBadge>{/if}
        {#if p.builtin}<TagBadge>{m.common_built_in()}</TagBadge>{:else}<TagBadge color="amber">{m.client_prof_filter_custom()}</TagBadge>{/if}
      {/snippet}
      {#snippet figures()}
        <span>{p.templates.length === 1 ? m.client_prof_templates_one() : m.client_prof_templates_other({ count: p.templates.length })}</span>
      {/snippet}
      {#snippet actions()}
        <RowMenu name={p.label} actions={[
          { label: m.common_edit(), run: () => (editing = { profile: p }) },
          p.seeded && !p.builtin && { label: m.destinations_restore(), run: () => void restore(p) },
          { label: m.common_delete(), run: () => void remove(p), danger: true },
        ]} />
      {/snippet}
    </ListRow>
  {/each}
</ListCard>

{#if editing}
  <ClientProfileModal
    profile={editing.profile}
    onclose={() => (editing = null)}
    onsaved={() => { editing = null; void load(); }}
  />
{/if}
