<script lang="ts">
  // The skill library: what the organisation knows. Knowing approves nothing:
  // a skill is opened, read, then approved in a profile.
  import { m } from '#lib/paraglide/messages.js';
  import { onMount } from 'svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode, fetchAllPages } from '#lib/api-helpers.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { toast } from '#lib/toast.svelte.js';
  import CatalogCard from '#lib/components/CatalogCard.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import FilterInput from '#lib/components/FilterInput.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import SegmentedControl from '#lib/components/forms/SegmentedControl.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import type { components } from '#lib/generated/api-types.js';
  import SkillReviewModal from './SkillReviewModal.svelte';

  type Skill = components['schemas']['LibrarySkill'];

  let skills = $state<Skill[]>([]);
  let loading = $state(true);
  let loadError = $state('');
  let query = $state('');
  let publisher = $state('');
  let approval = $state<'' | 'approved' | 'none'>('');
  let opened = $state<Skill | null>(null);
  let removing = $state<Skill | null>(null);

  const publishers = $derived([...new Set(skills.map((s) => s.publisher).filter(Boolean))].sort());
  const filtered = $derived.by(() => {
    const words = query.trim().toLowerCase();
    return skills.filter(
      (s) =>
        (!publisher || s.publisher === publisher) &&
        (!approval || (s.approved_in.length > 0) === (approval === 'approved')) &&
        [s.name, s.description, s.publisher].some((text) => text.toLowerCase().includes(words)),
    );
  });

  // Only the latest read lands.
  let reads = 0;
  async function load() {
    const read = ++reads;
    loading = true;
    loadError = '';
    try {
      const all = await fetchAllPages((offset, limit) => adminApi.GET('/api/v1/admin/skills', { params: { query: { offset, limit } } }));
      if (read === reads) skills = all;
    } catch (e: unknown) {
      if (read === reads) loadError = extractError(e, m.skills_load_failed());
    } finally {
      if (read === reads) loading = false;
    }
  }

  onMount(() => {
    void load();
  });

  /** The version just added; the newest otherwise. */
  let openedAt = $state<string | undefined>();

  function open(skill: NonNullable<typeof opened>) {
    openedAt = undefined;
    opened = skill;
  }

  // ── Add ──
  const form = useDirtyForm();
  let adding = $state(false);
  let from = $state<'github' | 'file'>('github');
  let url = $state('');
  let file = $state<File | null>(null);
  let saving = $state(false);
  let addError = $state<string | null>(null);

  export function openAdd() {
    from = 'github';
    url = '';
    file = null;
    addError = null;
    adding = true;
    form.markClean();
  }

  async function add() {
    saving = true;
    addError = null;
    const { data, error } =
      from === 'github'
        ? await adminApi.POST('/api/v1/admin/skills/actions/import', { body: { url: url.trim() } })
        : await adminApi.POST('/api/v1/admin/skills/actions/upload', {
            // The archive as it is, never as JSON.
            body: file as unknown as number[],
            bodySerializer: (body) => body as unknown as BodyInit,
            headers: { 'Content-Type': 'application/zip' },
          });
    saving = false;
    if (error || !data) {
      addError = extractError(error, m.skills_add_failed());
      return;
    }
    form.markClean();
    adding = false;
    openedAt = data.version_id;
    opened = data;
    void load();
  }

  async function remove() {
    const skill = removing;
    removing = null;
    if (!skill) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/skills/{id}', { params: { path: { id: skill.id } } });
    if (error) {
      toast.error(m.skills_remove_failed(), { body: extractError(error), code: extractErrorCode(error) ?? undefined });
      return;
    }
    toast.success(m.skills_removed_toast({ name: skill.name }));
    await load();
  }
</script>

<p class="text-xs text-(--text-secondary) mb-4 max-w-3xl">
  {m.skills_library_help()}
</p>

<div class="rounded-lg border border-(--border) bg-(--bg-card) overflow-hidden">
  <div class="flex flex-wrap items-center gap-3 px-6 py-4 border-b border-(--border)">
    <div class="min-w-[16rem] flex-1">
      <FilterInput bind:value={query} placeholder={m.skills_search()} matchInfo={m.mcp_catalog_matches({ shown: filtered.length, total: skills.length })} />
    </div>
    <SelectInput bind:value={publisher} fluid={false} aria-label={m.skills_publisher()}>
      <option value="">{m.skills_publisher_all()}</option>
      {#each publishers as p (p)}<option value={p}>{p}</option>{/each}
    </SelectInput>
    <SelectInput bind:value={approval} fluid={false} aria-label={m.skills_approval()}>
      <option value="">{m.skills_approval_any()}</option>
      <option value="approved">{m.skills_approval_yes()}</option>
      <option value="none">{m.skills_approval_no()}</option>
    </SelectInput>
  </div>

  {#if loadError}
    <div class="p-4"><FormError message={loadError} /></div>
  {:else if loading && skills.length === 0}
    <div class="grid grid-cols-1 gap-3 p-6 sm:grid-cols-2 lg:grid-cols-3">
      {#each Array(6) as _, i (i)}<Skeleton variant="card" />{/each}
    </div>
  {:else if filtered.length === 0}
    <EmptyState
      title={skills.length === 0 ? m.skills_none() : m.skills_no_match()}
      body={skills.length === 0 ? m.skills_none_help() : m.skills_no_match_help()}
    />
  {:else}
    <div class="grid grid-cols-1 gap-3 p-6 sm:grid-cols-2 lg:grid-cols-3">
      {#each filtered as s (s.id)}
        <CatalogCard testid="skill-card" title={s.name} description={s.description} icon="book" onclick={() => open(s)}>
          {#snippet badges()}
            {#if s.approved_in.length > 0}
              <span title={m.skills_approved_in({ names: s.approved_in.map((a) => a.profile_name).join(', ') })}><TagBadge color="indigo">{m.skills_approved()}</TagBadge></span>
            {/if}
            <TagBadge color={s.publisher ? 'cyan' : 'neutral'}>{s.publisher || (s.source ? m.skills_from_github() : m.skills_from_file())}</TagBadge>
            {#if s.versions[0]?.has_scripts}
              <span title={m.skills_scripts_help()}><TagBadge color="orange">{m.skills_scripts()}</TagBadge></span>
            {/if}
            {#if s.warning}<span title={s.warning}><TagBadge color="amber">{m.skills_read_first()}</TagBadge></span>{/if}
          {/snippet}
        </CatalogCard>
      {/each}
    </div>
  {/if}
</div>

{#if opened}
  <SkillReviewModal skill={opened} version={openedAt} onclose={() => (opened = null)} onchanged={load} onremove={() => {
    removing = opened;
    opened = null;
  }} />
{/if}

<FormModal
  open={adding}
  title={m.skills_add_title()}
  {form}
  {saving}
  error={addError}
  saveLabel={m.skills_add_submit()}
  saveDisabled={from === 'github' ? !url.trim() : !file}
  saveDisabledHint={from === 'github' ? m.skills_add_hint_url() : m.skills_add_hint_file()}
  onclose={() => (adding = false)}
  onsave={add}
>
  <div class="space-y-4">
    <SegmentedControl
      label={m.skills_add_from()}
      bind:value={from}
      options={[{ value: 'github', label: 'GitHub' /* i18n-ok: a product name */ }, { value: 'file', label: m.skills_add_zip() }]}
    />
    {#if from === 'github'}
      <FormField label={m.skills_add_url()} for="skill-url" help={m.skills_add_url_help()}>
        <TextInput id="skill-url" bind:value={url} oninput={form.markDirty} mono placeholder="https://github.com/acme/skills/tree/main/skills/release-notes" />
      </FormField>
    {:else}
      <FormField label={m.skills_add_file()} for="skill-file" help={m.skills_add_file_help()}>
        <input
          id="skill-file"
          type="file"
          accept=".zip,application/zip"
          class="block w-full text-sm text-(--text-secondary)"
          onchange={(e) => {
            file = e.currentTarget.files?.[0] ?? null;
            form.markDirty();
          }}
        />
      </FormField>
    {/if}
  </div>
</FormModal>

<ConfirmDialog
  open={removing !== null}
  title={m.skills_remove_title()}
  message={removing
    ? [
        m.skills_remove_body({ name: removing.name }),
        removing.approved_in.length > 0 ? m.skills_remove_profiles({ names: removing.approved_in.map((a) => a.profile_name).join(', ') }) : '',
        removing.seeded ? m.skills_remove_seeded() : '',
      ].filter(Boolean).join(' ')
    : ''}
  confirmLabel={m.common_remove()}
  destructive
  onconfirm={remove}
  oncancel={() => (removing = null)}
/>
