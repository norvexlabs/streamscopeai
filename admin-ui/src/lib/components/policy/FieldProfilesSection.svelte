<script lang="ts">
  // How the rules read each tool's fields: one line per (tool, field), and what the
  // recent traffic holds that no line covers yet.
  import { onMount } from 'svelte';
  import { m } from '#lib/paraglide/messages.js';
  import type { components } from '#lib/generated/api-types.js';
  import type { FilterChip } from '#lib/browse/filterChips.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages, restoredText } from '#lib/api-helpers.js';
  import { ask } from '#lib/ask.svelte.js';
  import { formatDecimal, formatNumber } from '#lib/formatters.js';
  import { LatestRead } from '#lib/latestRead.js';
  import { toast } from '#lib/toast.svelte.js';
  import FieldProfileEditModal from '#lib/components/FieldProfileEditModal.svelte';
  import FilterInput from '#lib/components/FilterInput.svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import FilterBar from '#lib/components/filter/FilterBar.svelte';
  import FilterField from '#lib/components/filter/FilterField.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';

  type FieldProfile = components['schemas']['FieldProfile'];
  type DiscoveredField = components['schemas']['DiscoveredField'];

  const NORMALISERS = ['shell', 'url', 'sql', 'path', 'patch', 'raw'];

  let fieldProfiles = $state<FieldProfile[]>([]);
  let loading = $state(true);
  let failure = $state('');

  let filterQ = $state('');
  let filterNorm = $state('');
  let filterSource = $state<'' | 'builtin' | 'custom'>('');

  let editModalOpen = $state(false);
  let editing = $state<FieldProfile | null>(null);

  let discoveryOpen = $state(false);
  let discovered = $state<DiscoveredField[]>([]);
  let discovering = $state(false);
  let discoveryFailure = $state('');

  const reads = new LatestRead();
  async function load() {
    const landed = reads.begin('field-profiles');
    try {
      const rows = await fetchAllPages<FieldProfile>((offset, limit) =>
        adminApi.GET('/api/v1/admin/tool-field-profiles', { params: { query: { offset, limit } } }));
      if (!landed()) return;
      fieldProfiles = rows;
      failure = '';
    } catch (e: unknown) {
      if (!landed()) return;
      failure = extractError(e);
    }
    loading = false;
  }
  onMount(() => void load());

  async function discover() {
    discovering = true;
    const { data, error } = await adminApi.GET('/api/v1/admin/tool-field-profiles/discover', {});
    discoveryFailure = error ? extractError(error) : '';
    discovered = data?.fields ?? [];
    discovering = false;
  }
  function toggleDiscovery() {
    discoveryOpen = !discoveryOpen;
    if (discoveryOpen && discovered.length === 0) void discover();
  }

  function openEditor(profile: FieldProfile | null) {
    editing = profile;
    editModalOpen = true;
  }
  const register = (f: DiscoveredField) => openEditor({
    tool_pattern: f.tool_pattern,
    field: f.field,
    tool_id: f.suggested_tool_id ?? '',
    mcp_server: f.mcp_server ?? null,
    normalizer: 'raw',
    priority: 100,
    is_builtin: false,
  });

  function handleSaved() {
    toast.success(editing?.id ? m.field_profile_updated() : m.field_profile_created());
    void load();
    if (discoveryOpen) void discover();
  }

  const nameOf = (p: FieldProfile) => `${p.tool_pattern} · arg.${p.field}`;

  async function remove(p: FieldProfile) {
    const name = nameOf(p);
    const yes = await ask({
      title: m.field_profile_delete_title(),
      message: p.is_builtin ? m.field_profile_delete_builtin({ name }) : m.field_profile_delete_body({ name }),
      confirmLabel: m.common_delete(),
      destructive: true,
    });
    if (!yes) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/tool-field-profiles/{id}', { params: { path: { id: p.id ?? '' } } });
    if (error) {
      toast.error(m.field_profile_delete_failed(), { body: extractError(error) });
      return;
    }
    toast.success(m.field_profile_deleted());
    await load();
  }

  async function resetBuiltins() {
    if (!(await ask({ title: m.field_profile_reset_title(), message: m.field_profile_reset_body(), confirmLabel: m.field_profile_reset_title(), destructive: true }))) return;
    const { data, error } = await adminApi.POST('/api/v1/admin/tool-field-profiles/actions/reset', {});
    if (error) {
      toast.error(m.field_profile_reset_failed(), { body: extractError(error) });
      return;
    }
    toast.success(restoredText(data) ?? m.field_profile_restored());
    await load();
  }

  const shown = $derived.by(() => {
    const needle = filterQ.trim().toLowerCase();
    return fieldProfiles.filter((p) =>
      (!filterNorm || p.normalizer === filterNorm)
      && (!filterSource || (filterSource === 'builtin') === !!p.is_builtin)
      && (!needle || [p.id, p.tool_id, p.description, p.source, p.tool_pattern, p.field, p.mcp_server].some((v) => v?.toLowerCase().includes(needle))));
  });
  const chips = $derived<FilterChip[]>(filterSource
    ? [{ keys: ['source'], label: m.tool_rule_filter_source(), text: filterSource === 'builtin' ? m.tool_rule_builtin() : m.tool_rule_custom() }]
    : []);

  /** Which tools a line reads, and where it comes from. */
  const reach = (p: FieldProfile): string => [
    p.app_filter && m.tool_rule_app_chip({ filter: p.app_filter }),
    p.wire_field && p.wire_field !== p.field && m.field_profile_wire_note({ field: p.wire_field }),
    m.field_profile_priority({ priority: p.priority ?? 100 }),
    p.source && m.field_profile_source_note({ source: p.source }),
  ].filter(Boolean).join(' · ');
</script>

<div class="mb-3 flex flex-wrap items-start justify-between gap-3">
  <p class="max-w-3xl grow basis-80 text-sm text-(--text-secondary)"><RichText text={m.field_profile_intro()} /></p>
  <div class="flex shrink-0 flex-wrap items-center gap-2">
    <button type="button" onclick={toggleDiscovery} aria-expanded={discoveryOpen} class="btn-secondary">{m.field_profile_discover()}</button>
    <button type="button" onclick={resetBuiltins} class="btn-secondary">{m.field_profile_reset_button()}</button>
    <button type="button" onclick={() => openEditor(null)} class="btn-primary">{m.profile_new_button()}</button>
  </div>
</div>

{#if discoveryOpen}
  <section class="mb-5" aria-label={m.field_profile_seen_title()}>
    <div class="mb-2 flex items-center justify-between gap-3">
      <h2 class="text-sm font-medium text-(--text-primary)">{m.field_profile_seen_title()}</h2>
      <button type="button" onclick={() => void discover()} class="text-xs text-(--accent) hover:underline">{m.field_profile_refresh()}</button>
    </div>
    <ListCard
      loading={discovering}
      error={discoveryFailure}
      errorTitle={m.field_profile_discovery_failed()}
      onretry={() => void discover()}
      empty={discovered.length === 0}
      emptyTitle={m.field_profile_none_seen()}
    >
      {#each discovered as f (`${f.tool_name}\n${f.field}`)}
        <ListRow testid="discovered-field" name="{f.tool_name} · {f.field}">
          {#snippet badges()}
            {#if f.mcp_server}<TagBadge color="violet">mcp:{f.mcp_server}</TagBadge>{/if}
            {#if f.suggested_tool_id}
              <TagBadge color="teal" title={m.field_profile_suggested_by({ source: f.suggestion_source ?? m.field_profile_classifier(), confidence: formatDecimal(f.suggestion_confidence ?? 0, 2) })}>→ {f.suggested_tool_id}</TagBadge>
            {/if}
          {/snippet}
          {#snippet figures()}<span>{f.occurrences === 1 ? m.field_profile_seen_one() : m.field_profile_seen_other({ count: formatNumber(f.occurrences) })}</span>{/snippet}
          {#snippet actions()}
            {#if f.already_covered}
              <span class="text-xs text-(--text-tertiary)">{m.field_profile_covered()}</span>
            {:else}
              <button type="button" class="text-xs text-(--accent) hover:underline" onclick={() => register(f)}>{m.field_profile_register()}</button>
            {/if}
          {/snippet}
        </ListRow>
      {/each}
    </ListCard>
  </section>
{/if}

<FilterBar
  class="mb-3"
  active={chips}
  dirty={!!(filterQ || filterNorm)}
  onremove={() => (filterSource = '')}
  onclear={() => (filterQ = filterNorm = filterSource = '')}
>
  <FilterField label={m.field_profile_search()} class="min-w-50 flex-1">
    <FilterInput bind:value={filterQ} label={m.field_profile_search()} placeholder={m.field_profile_search_placeholder()} />
  </FilterField>
  <FilterField label={m.field_profile_normaliser()} class="min-w-36">
    <SelectInput bind:value={filterNorm}>
      <option value="">{m.field_profile_all_normalisers()}</option>
      {#each NORMALISERS as name (name)}<option value={name}>{name}</option>{/each}
    </SelectInput>
  </FilterField>
  {#snippet more()}
    <FilterField label={m.tool_rule_filter_source()}>
      <SelectInput bind:value={filterSource}>
        <option value="">{m.tool_rule_all_sources()}</option>
        <option value="builtin">{m.tool_rule_builtin()}</option>
        <option value="custom">{m.tool_rule_custom()}</option>
      </SelectInput>
    </FilterField>
  {/snippet}
</FilterBar>

<ListCard
  {loading}
  error={failure}
  errorTitle={m.field_profile_load_failed()}
  onretry={() => void load()}
  empty={shown.length === 0}
  emptyTitle={fieldProfiles.length === 0 ? m.field_profile_none() : m.field_profile_none_match()}
  emptyBody={fieldProfiles.length === 0 ? m.field_profile_none_hint() : undefined}
>
  {#each shown as p (p.id)}
    <ListRow testid="field-profile" name={nameOf(p)} code={p.tool_id} description={p.description} onopen={() => openEditor(p)}>
      {#snippet badges()}
        <TagBadge>{p.normalizer}</TagBadge>
        {#if p.mcp_server}<TagBadge color="violet">mcp:{p.mcp_server}</TagBadge>{/if}
        {#if p.is_builtin}<TagBadge>{m.tool_rule_chip_builtin()}</TagBadge>{/if}
      {/snippet}
      {#snippet about()}<p class="mt-0.5 truncate text-xs text-(--text-tertiary)">{reach(p)}</p>{/snippet}
      {#snippet actions()}
        <RowMenu name={nameOf(p)} actions={[
          { label: m.common_edit(), run: () => openEditor(p) },
          { label: m.common_delete(), run: () => void remove(p), danger: true },
        ]} />
      {/snippet}
    </ListRow>
  {/each}
</ListCard>

<FieldProfileEditModal open={editModalOpen} initial={editing} onclose={() => (editModalOpen = false)} onsaved={handleSaved} />
