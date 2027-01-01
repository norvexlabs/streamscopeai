<script lang="ts">
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import ProfileKindBadge from './ProfileKindBadge.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  import { untrack } from 'svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode, fetchAllPages } from '#lib/api-helpers.js';
  import { readSwitches } from '#lib/profileContent.svelte.js';
  import { promotionDiff } from '#lib/profileSwitches.js';
  import { profileLists, profileLite, type ProfileListKind } from '#lib/scope.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import { toast } from '#lib/toast.svelte.js';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import { page } from '$app/state';
  import { goto } from '$app/navigation';
  import { Popover } from 'bits-ui';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
  import { scopeHref } from '#lib/tenant.js';
  import { usedByLabel } from '#lib/profileUsage.js';
  import { PROFILE_KINDS, profileCount } from '#lib/profileKinds.js';
  import type { ToolEnforcementChoice } from '#lib/toolEnforcement.js';

  type Profile = components['schemas']['Profile'];

  interface Props {
    /** Which profile family this manager operates on. */
    kind: ProfileListKind;
    /** Lazy-load gate — defer until the hosting tab/section is shown. */
    activate?: boolean;
  }

  let { kind, activate = true }: Props = $props();

  /** What this kind is called and does (`PROFILE_KINDS`: one entry per kind). */
  const info = $derived(PROFILE_KINDS[kind]);
  /** Base route of this kind's drill-down editor — the single, uniform path
   *  every profile card (and the shared-baseline card) links into. */
  const basePath = $derived(`${info.root}/profiles`);
  let profiles = $state<Profile[]>([]);
  /** The first read has ended: a later one keeps the rows on screen. */
  let loaded = $state(false);
  let loadError = $state('');

  // A kind whose profiles each own their whole content:
  // always Standalone, a copy of another or the seed, never Off for a workspace.
  const copiesOnly = $derived(info.standaloneOnly);
  const noun = $derived(info.noun);

  async function load() {
    loadError = '';
    const read = profileLists.begin(kind);
    try {
      profiles = await fetchAllPages((offset, limit) => adminApi.GET('/api/v1/admin/profiles', { params: { query: { kind, offset, limit } } }));
      // Keep the shared profile list (drives the workspace pickers) in sync.
      profileLists.land(read, profiles.map(profileLite));
    } catch (e) {
      loadError = extractError(e, m.profile_load_failed({ nouns: info.nouns }));
    }
    loaded = true;
  }

  $effect(() => {
    // Only these two drive it: what the load reads (the tenant) does not.
    if (activate && !loaded) untrack(load);
  });

  // ── Create ──
  const createForm = useDirtyForm();
  const editForm = useDirtyForm();
  /** Why the open dialog was refused. */
  let formError = $state('');
  let showCreate = $state(false);
  let newName = $state('');
  let newDescription = $state('');
  /** 'layered' inherits the Default; 'standalone' owns its full content. */
  let newMode = $state<'layered' | 'standalone'>('layered');
  /** 'blank' | 'seed' | a profile id to deep-copy from. 'seed' is only offered
   *  for standalone (a layered profile already has the Default beneath it). */
  let startSource = $state('blank');
  let creating = $state(false);
  /** Tool policy only: the new profile's mode. A Layered one follows the
   *  Default unless the admin picks one; a Standalone one starts observing. */
  let newEnforcement = $state<ToolEnforcementChoice>('follow');
  const isTools = $derived(kind === 'tools');

  // A Standalone profile cannot follow: 'follow' becomes Observe while it is
  // Standalone, and comes back if the admin returns to Layered without
  // choosing a mode of their own meanwhile.
  let enforcementForced = $state(false);
  $effect(() => {
    if (newMode === 'standalone' && newEnforcement === 'follow') {
      newEnforcement = 'observe';
      enforcementForced = true;
    } else if (newMode === 'layered' && enforcementForced) {
      newEnforcement = 'follow';
      enforcementForced = false;
    }
  });

  // A layered profile can't start from the seed (it would duplicate the Default).
  $effect(() => {
    if (newMode === 'layered' && startSource === 'seed') startSource = 'blank';
  });

  function openCreate() {
    newName = ''; newDescription = '';
    if (copiesOnly) {
      // A copy of the Default unless the admin picks another start.
      newMode = 'standalone';
      startSource = profiles.find((p) => p.is_default)?.id ?? 'seed';
    } else {
      newMode = 'layered'; startSource = 'blank';
    }
    newEnforcement = 'follow';
    enforcementForced = false;
    formError = '';
    createForm.markClean();
    showCreate = true;
  }

  async function create() {
    creating = true;
    formError = '';
    const content =
      startSource === 'blank'
        ? ({ kind: 'blank' } as const)
        : startSource === 'seed'
          ? ({ kind: 'seed' } as const)
          : ({ kind: 'copy', id: startSource } as const);
    const start_from =
      newMode === 'standalone'
        ? ({ mode: 'standalone', content } as const)
        : ({ mode: 'layered', content } as const);
    const { error } = await adminApi.POST('/api/v1/admin/profiles', {
      body: {
        kind,
        name: newName.trim(),
        description: newDescription.trim() || null,
        start_from,
        tool_enforcement: isTools && newEnforcement !== 'follow' ? newEnforcement : undefined,
      },
    });
    creating = false;
    if (error) {
      formError = extractErrorCode(error) === 'profile_name_taken' ? m.profile_name_taken() : extractError(error, m.profile_create_failed());
      return;
    }
    toast.success(m.profile_created());
    createForm.markClean();
    showCreate = false;
    await load();
  }

  // ── Rename ──
  let showEdit = $state(false);
  let editId = $state('');
  let editName = $state('');
  let editDescription = $state('');
  let saving = $state(false);

  function openEdit(p: Profile) {
    editId = p.id; editName = p.name; editDescription = p.description ?? '';
    formError = '';
    editForm.markClean();
    showEdit = true;
  }

  async function saveEdit() {
    saving = true;
    formError = '';
    const { error } = await adminApi.PATCH('/api/v1/admin/profiles/{id}', {
      params: { path: { id: editId } },
      body: { name: editName.trim(), description: editDescription.trim() || null },
    });
    saving = false;
    if (error) {
      formError = extractErrorCode(error) === 'profile_name_taken' ? m.profile_name_taken() : extractError(error, m.common_save_failed());
      return;
    }
    toast.success(m.profile_updated());
    editForm.markClean();
    showEdit = false;
    await load();
  }

  // ── Set as default ──
  // It asks first where the workspaces that follow the Default get something else:
  // the clients or skills of their developers, or what runs on their requests.
  let confirmDefault = $state<{ profile: Profile; message: string } | null>(null);
  /** Tool policy: the mode the promoted profile's own workspaces move to —
   *  the new Default runs in the old Default's mode — when it differs from the
   *  one they run in now. */
  function modeChangeOnPromotion(p: Profile): string | null {
    if (!isTools) return null;
    const base = profiles.find((d) => d.is_default)?.effective_tool_enforcement;
    if (!base || base === p.effective_tool_enforcement) return null;
    return base;
  }
  /** What the promotion changes, or `null` when it changes nothing. */
  async function promotionMessage(p: Profile): Promise<string | null> {
    const { name } = p;
    if (kind === 'client_access') return m.profile_promote_clients({ name });
    if (kind === 'skills_mcp') return m.profile_promote_skills({ name });
    if (kind === 'transform' || kind === 'expert') {
      const base = profiles.find((d) => d.is_default);
      if (!base) return null;
      const [before, after] = await Promise.all([readSwitches(kind, base.id), readSwitches(kind, p.id)]);
      if (!before.data || !after.data) throw new Error(extractError(before.error ?? after.error));
      const { starts, stops } = promotionDiff(before.data, after.data);
      if (starts.length + stops.length === 0) return null;
      return [
        m.profile_promote_catalog({ name }),
        starts.length > 0 && m.profile_promote_starts({ names: starts.join(', ') }),
        stops.length > 0 && m.profile_promote_stops({ names: stops.join(', ') }),
      ].filter(Boolean).join(' ');
    }
    const mode = modeChangeOnPromotion(p);
    const old = profiles.find((d) => d.is_default)?.name;
    // A Layered profile takes the rules of the Default along; one that stands alone does not.
    const leaves = old && p.standalone && (kind === 'tools' || kind === 'export');
    return [
      m.profile_promote_followers({ name }),
      leaves && m.profile_promote_without({ old }),
      mode && (mode === 'observe' ? m.profile_promote_observe({ name }) : m.profile_promote_block({ name })),
    ].filter(Boolean).join(' ');
  }
  async function askDefault(p: Profile) {
    let message: string | null;
    try {
      message = await promotionMessage(p);
    } catch (e: unknown) {
      toast.error(m.profile_set_default_failed(), { body: extractError(e) });
      return;
    }
    if (message) confirmDefault = { profile: p, message };
    else await setDefault(p);
  }
  async function setDefault(p: Profile) {
    confirmDefault = null;
    const { error } = await adminApi.POST('/api/v1/admin/profiles/{id}/actions/set-default', {
      params: { path: { id: p.id } },
    });
    if (error) { toast.error(m.profile_set_default_failed(), { body: extractError(error) }); return; }
    toast.success(m.profile_now_default({ name: p.name }));
    await load();
  }

  // ── Delete ──
  let deleting = $state<Profile | null>(null);
  async function doDelete() {
    if (!deleting) return;
    const idToDelete = deleting.id;
    deleting = null;
    const { error } = await adminApi.DELETE('/api/v1/admin/profiles/{id}', {
      params: { path: { id: idToDelete } },
    });
    if (error) {
      const code = extractErrorCode(error);
      if (code === 'profile_default_protected') {
        toast.error(m.profile_delete_default(), { body: m.profile_delete_default_body() });
      } else {
        toast.error(m.common_delete_failed(), { body: extractError(error) });
      }
      return;
    }
    toast.success(m.profile_deleted());
    await load();
  }

  function manageLink(id: string): string {
    return scopeHref(page.params.slug ?? '', page.url.pathname, `${basePath}/${id}`);
  }
</script>

<div class="mb-3 flex items-center justify-between gap-4">
  <p class="text-sm text-(--text-secondary)">
    {copiesOnly ? m.profile_intro_short_copies() : m.profile_intro_short_layers()}
    <Popover.Root>
      <Popover.Trigger class="ml-1 text-(--accent) hover:underline">{m.profile_how()}</Popover.Trigger>
      <Popover.Portal>
        <Popover.Content align="start" sideOffset={6} aria-label={m.profile_how()} class="z-50 w-96 max-w-[calc(100vw-2rem)] rounded-xl border border-(--border) bg-(--bg-secondary) p-4 text-sm text-(--text-secondary) shadow-(--shadow-pop)">
          <RichText text={copiesOnly ? m.profile_intro_copies({ distinct: info.distinct }) : m.profile_intro_layers({ nothing: info.offRuns })} />
          {info.openHint}
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  </p>
  <button onclick={openCreate} class="btn-primary shrink-0">{m.profile_new_button()}</button>
</div>

<ListCard
  loading={!loaded}
  error={loadError}
  errorTitle={m.profile_load_failed({ nouns: info.nouns })}
  onretry={load}
  empty={profiles.length === 0}
  emptyTitle={m.profile_empty_title({ nouns: info.nouns })}
  emptyBody={m.profile_empty_body({ distinct: info.distinct })}
  label={info.nouns}
>
  {#each profiles as p (p.id)}
    {const count = $derived(profileCount(info, p))}
    {const workspaces = $derived(p.used_by.map((w) => w.name))}
    <ListRow testid="profile-row" name={p.name} href={manageLink(p.id)} description={p.description}>
      {#snippet badges()}
        <ProfileKindBadge isDefault={p.is_default} standalone={p.standalone} standaloneOnly={copiesOnly} />
        {#if p.effective_tool_enforcement === 'observe'}
          <span class="inline-flex" data-testid="profile-observe">
            <TagBadge color="blue" title={m.tool_policy_observe_chip_hint()}>{!p.tool_enforcement && !p.is_default && !p.standalone ? m.tool_policy_observe_default() : m.common_observe()}</TagBadge>
          </span>
        {/if}
      {/snippet}
      {#snippet about()}
        <p class="mt-0.5 truncate text-xs text-(--text-secondary)" data-testid="profile-used-by" title={workspaces.join(', ')}>{usedByLabel(workspaces)}</p>
      {/snippet}
      {#snippet figures()}
        {#if count}<span title={count.title}>{count.text}</span>{/if}
      {/snippet}
      {#snippet actions()}
        <RowMenu name={p.name} actions={[
          { label: m.common_edit(), run: () => void goto(manageLink(p.id)) },
          { label: m.profile_rename(), run: () => openEdit(p) },
          p.is_default || p.ready_made ? null : { label: m.profile_set_default(), run: () => void askDefault(p) },
          p.is_default ? null : { label: m.common_delete(), run: () => (deleting = p), danger: true },
        ]} />
      {/snippet}
    </ListRow>
  {/each}
</ListCard>

<!-- Create -->
<FormModal
  open={showCreate}
  title={m.profile_new_title({ noun })}
  form={createForm}
  saving={creating}
  error={formError}
  saveLabel={m.common_create()}
  saveDisabled={!newName.trim()}
  saveDisabledHint={m.form_name_required()}
  maxWidth="max-w-md"
  onclose={() => (showCreate = false)}
  onsave={create}
>
  <div class="space-y-4" oninput={createForm.markDirty}>
    <FormField label={m.common_name()}><TextInput bind:value={newName} placeholder={info.placeholder} /></FormField>
    <FormField label={m.common_description()}><TextInput bind:value={newDescription} placeholder={m.common_optional()} /></FormField>
    {#if copiesOnly}
    <FormField label={m.profile_start_from()} help={m.profile_start_from_help()}>
      <SelectInput bind:value={startSource}>
        {#each profiles as p (p.id)}
          <option value={p.id}>{p.is_default ? m.profile_copy_of_default({ name: p.name }) : m.profile_copy_of({ name: p.name })}</option>
        {/each}
        <option value="seed">{info.seedOption}</option>
      </SelectInput>
    </FormField>
    {:else}
    <FormField label={m.profile_relationship()} help={newMode === 'layered'
      ? m.profile_relationship_layered()
      : m.profile_relationship_standalone()}>
      <SelectInput bind:value={newMode}>
        <option value="layered">{m.profile_option_layered()}</option>
        <option value="standalone">{m.profile_option_standalone()}</option>
      </SelectInput>
    </FormField>
    <FormField label={m.profile_start_from()}>
      <SelectInput bind:value={startSource}>
        {#if newMode === 'standalone' && info.seedOption}
          <option value="seed">{info.seedOption}</option>
        {/if}
        <option value="blank">{info.blankOption ?? (newMode === 'layered' ? m.profile_blank_layered() : m.profile_blank_standalone())}</option>
        {#each profiles as p (p.id)}
          <option value={p.id}>{p.is_default ? m.profile_copy_of_default({ name: p.name }) : m.profile_copy_of({ name: p.name })}</option>
        {/each}
      </SelectInput>
    </FormField>
    {#if isTools}
    <FormField label={m.common_mode()} help={m.tool_policy_observe_help()}>
      <SelectInput bind:value={newEnforcement} onchange={() => (enforcementForced = false)}>
        {#if newMode === 'layered'}
          <option value="follow">{m.tool_policy_follow_default()}</option>
        {/if}
        <option value="observe">{m.tool_policy_option_observe()}</option>
        <option value="enforce">{m.tool_policy_option_block()}</option>
      </SelectInput>
    </FormField>
    {/if}
    {/if}
  </div>
</FormModal>

<!-- Rename -->
<FormModal
  open={showEdit}
  title={m.profile_edit_title({ noun })}
  form={editForm}
  {saving}
  error={formError}
  saveLabel={m.common_save()}
  saveDisabled={!editName.trim()}
  saveDisabledHint={m.form_name_required()}
  maxWidth="max-w-md"
  onclose={() => (showEdit = false)}
  onsave={saveEdit}
>
  <div class="space-y-4" oninput={editForm.markDirty}>
    <FormField label={m.common_name()}><TextInput bind:value={editName} /></FormField>
    <FormField label={m.common_description()}><TextInput bind:value={editDescription} placeholder={m.common_optional()} /></FormField>
  </div>
</FormModal>

<ConfirmDialog
  open={!!deleting}
  title={m.profile_delete_title({ noun })}
  message={[m.profile_delete_body(), deleting && info.deleteTells?.(deleting.rule_count)].filter(Boolean).join(' ')}
  confirmLabel={m.common_delete()}
  destructive
  onconfirm={doDelete}
  oncancel={() => (deleting = null)}
/>

<ConfirmDialog
  open={!!confirmDefault}
  title={m.profile_set_default()}
  message={confirmDefault?.message ?? ''}
  confirmLabel={m.profile_set_default()}
  onconfirm={() => confirmDefault && void setDefault(confirmDefault.profile)}
  oncancel={() => (confirmDefault = null)}
/>
