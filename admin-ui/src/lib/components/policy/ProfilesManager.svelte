<script lang="ts">
  import Skeleton from '#lib/components/Skeleton.svelte';
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import { untrack } from 'svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import { profileLists, profileLite, type ProfileListKind } from '#lib/scope.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import { toast } from '#lib/toast.svelte.js';
  import Modal from '#lib/components/Modal.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import { page } from '$app/state';
  import { goto } from '$app/navigation';
  import { Popover } from 'bits-ui';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
  import { scopeHref } from '#lib/tenant.js';
  import { fetchAllPages } from '#lib/api-helpers.js';
  import { profileUsage, usedByLabel } from '#lib/profileUsage.js';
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
  let loading = $state(true);
  let loaded = $state(false);
  let loadError = $state('');

  // A kind whose profiles each own their whole content (Portal & clients):
  // always Standalone, a copy of another or the seed, never Off for a workspace.
  const isClientAccess = $derived(info.standaloneOnly);
  const noun = $derived(info.noun);

  // The workspaces each profile applies to — shown for Portal & clients, whose
  // Default switch reaches developers at their next provision, sync or run. `null` until read (and when the
  // read failed): the line is then left out, never shown as "no workspace".
  let usage = $state<Map<string, string[]> | null>(null);
  // Only the latest read lands: a slower one never overwrites it.
  let usageRead = 0;

  /** Read in the background: the list and its actions never wait for it. */
  async function loadUsage(list: Profile[]) {
    const read = ++usageRead;
    let next: Map<string, string[]> | null = null;
    try {
      const workspaces = await fetchAllPages((offset, limit) =>
        adminApi.GET('/api/v1/admin/workspaces', { params: { query: { offset, limit } } }));
      next = profileUsage(kind, list, workspaces);
    } catch {
      next = null;
    }
    if (read === usageRead) usage = next;
  }

  async function load() {
    loading = true;
    loadError = '';
    const read = profileLists.begin(kind);
    const { data, error } = await adminApi.GET('/api/v1/admin/profiles', {
      params: { query: { kind, offset: 0, limit: 200 } },
    });
    if (error) {
      loadError = extractError(error, m.profile_load_failed({ nouns: info.nouns }));
    } else {
      profiles = data?.items ?? [];
      // Keep the shared profile list (drives the workspace pickers) in sync.
      profileLists.land(read, profiles.map(profileLite));
      if (isClientAccess) void loadUsage(profiles);
    }
    loading = false;
    loaded = true;
  }

  $effect(() => {
    // Only these two drive it: what the load reads (the tenant) does not.
    if (activate && !loaded) untrack(load);
  });

  // ── Create ──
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
    if (isClientAccess) {
      // A copy of the Default unless the admin picks another start.
      newMode = 'standalone';
      startSource = profiles.find((p) => p.is_default)?.id ?? 'seed';
    } else {
      newMode = 'layered'; startSource = 'blank';
    }
    newEnforcement = 'follow';
    enforcementForced = false;
    showCreate = true;
  }

  async function create() {
    if (!newName.trim()) return;
    creating = true;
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
      const code = extractErrorCode(error);
      if (code === 'profile_name_taken') {
        toast.error(m.profile_name_taken(), { body: m.profile_name_taken_body() });
      } else {
        toast.error(m.profile_create_failed(), { body: extractError(error), code: code ?? undefined });
      }
      return;
    }
    toast.success(m.profile_created());
    showCreate = false;
    await load();
  }

  // ── Rename ──
  let showEdit = $state(false);
  let editId = $state('');
  let editName = $state('');
  let editDescription = $state('');

  function openEdit(p: Profile) {
    editId = p.id; editName = p.name; editDescription = p.description ?? '';
    showEdit = true;
  }

  async function saveEdit() {
    if (!editName.trim()) return;
    const { error } = await adminApi.PATCH('/api/v1/admin/profiles/{id}', {
      params: { path: { id: editId } },
      body: { name: editName.trim(), description: editDescription.trim() || null },
    });
    if (error) { toast.error(m.common_save_failed(), { body: extractError(error) }); return; }
    toast.success(m.profile_updated());
    showEdit = false;
    await load();
  }

  // ── Set as default ──
  // Portal & clients asks first: the switch reaches every developer of the
  // workspaces on the Default at their next provision, sync or run.
  let confirmDefault = $state<Profile | null>(null);
  /** Tool policy: the mode the promoted profile's own workspaces move to —
   *  the new Default runs in the old Default's mode — when it differs from the
   *  one they run in now. */
  function modeChangeOnPromotion(p: Profile): string | null {
    if (!isTools) return null;
    const base = profiles.find((d) => d.is_default)?.effective_tool_enforcement;
    if (!base || base === p.effective_tool_enforcement) return null;
    return base;
  }
  const promotionMode = $derived(confirmDefault ? modeChangeOnPromotion(confirmDefault) : null);
  const promotionMessage = $derived.by(() => {
    const name = confirmDefault?.name ?? m.profile_this();
    if (isClientAccess) return m.profile_promote_clients({ name });
    return promotionMode === 'observe' ? m.profile_promote_observe({ name }) : m.profile_promote_block({ name });
  });
  function askDefault(p: Profile) {
    if (isClientAccess || modeChangeOnPromotion(p)) confirmDefault = p;
    else void setDefault(p);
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
  let confirmId = $state('');
  function askDelete(p: Profile) {
    confirmId = p.id;
  }
  async function doDelete() {
    const idToDelete = confirmId;
    confirmId = '';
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
    {isClientAccess ? m.profile_intro_short_copies() : m.profile_intro_short_layers()}
    <Popover.Root>
      <Popover.Trigger class="ml-1 text-(--accent) hover:underline">{m.profile_how()}</Popover.Trigger>
      <Popover.Portal>
        <Popover.Content align="start" sideOffset={6} aria-label={m.profile_how()} class="z-50 w-96 max-w-[calc(100vw-2rem)] rounded-xl border border-(--border) bg-(--bg-secondary) p-4 text-sm text-(--text-secondary) shadow-(--shadow-pop)">
          <RichText text={isClientAccess ? m.profile_intro_copies({ distinct: info.distinct }) : m.profile_intro_layers({ nothing: info.offRuns })} />
          {info.openHint}
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  </p>
  <button onclick={openCreate} class="btn-primary shrink-0">{m.profile_new_button()}</button>
</div>

{#if loading}
  <Skeleton />
{:else if loadError}
  <FormError message={loadError} />
{:else}
  {#if profiles.length === 0}
    <EmptyState title={m.profile_empty_title({ nouns: info.nouns })} body={m.profile_empty_body({ distinct: info.distinct })} />
  {:else}
    <div class="card divide-y divide-(--border)">
      {#each profiles as p (p.id)}
        <div class="px-4 py-2 flex items-center justify-between gap-4 hover:bg-(--bg-elevated)" data-testid="profile-row" data-profile={p.name}>
          <a href={manageLink(p.id)} class="min-w-0 flex-1 group">
            <div class="flex items-center gap-2">
              <span class="text-sm text-(--text-primary) group-hover:text-(--accent) truncate">{p.name}</span>
              {#if p.is_default}
                <span class="px-2 py-0.5 text-[10px] rounded-full bg-(--accent)/10 text-(--accent)">{m.common_default()}</span>
              {:else if isClientAccess}
                <!-- Every profile of the kind is an independent copy: no mode to tell apart. -->
              {:else if p.standalone}
                <span class="px-2 py-0.5 text-[10px] rounded-full bg-(--bg-secondary) text-(--text-secondary)">{m.profile_standalone()}</span>
              {:else}
                <span class="px-2 py-0.5 text-[10px] rounded-full bg-(--bg-secondary) text-(--text-secondary)">{m.profile_layered()}</span>
              {/if}
              {#if p.effective_tool_enforcement === 'observe'}
                <span class="px-2 py-0.5 text-[10px] rounded-full bg-(--tag-blue-bg) text-(--tag-blue-text)" data-testid="profile-observe"
                  title={m.tool_policy_observe_chip_hint()}>{!p.tool_enforcement && !p.is_default && !p.standalone ? m.tool_policy_observe_default() : m.common_observe()}</span>
              {/if}
            </div>
            {#if p.description}<p class="text-xs text-(--text-secondary) truncate">{p.description}</p>{/if}
            {#if isClientAccess && usage}
              <p class="text-xs text-(--text-secondary) truncate" data-testid="profile-used-by" title={(usage.get(p.id) ?? []).join(', ')}>{usedByLabel(usage.get(p.id) ?? [])}</p>
            {/if}
          </a>
          <div class="flex items-center gap-4 shrink-0">
            {#if profileCount(info, p)}
              {const count = $derived(profileCount(info, p))}
              <span class="text-xs tabular-nums text-(--text-secondary)" title={count?.title}>{count?.text}</span>
            {/if}
            <RowMenu name={p.name} actions={[
              { label: m.common_edit(), run: () => void goto(manageLink(p.id)) },
              { label: m.profile_rename(), run: () => openEdit(p) },
              p.is_default || p.ready_made ? null : { label: m.profile_set_default(), run: () => askDefault(p) },
              p.is_default ? null : { label: m.common_delete(), run: () => askDelete(p), danger: true },
            ]} />
          </div>
        </div>
      {/each}
    </div>
  {/if}
{/if}

<!-- Create -->
<Modal open={showCreate} title={m.profile_new_title({ noun })} onclose={() => (showCreate = false)} maxWidth="max-w-md">
  <div class="space-y-4">
    <FormField label={m.common_name()}><TextInput bind:value={newName} placeholder={info.placeholder} /></FormField>
    <FormField label={m.common_description()}><TextInput bind:value={newDescription} placeholder={m.common_optional()} /></FormField>
    {#if isClientAccess}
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
        {#if newMode === 'standalone'}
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
    <div class="flex justify-end gap-2">
      <button onclick={() => (showCreate = false)} class="px-4 py-1.5 text-sm rounded-lg text-(--text-secondary) hover:text-(--text-primary)">{m.common_cancel()}</button>
      <button onclick={create} disabled={creating || !newName.trim()} class="px-4 py-1.5 text-sm rounded-lg bg-(--accent) text-(--accent-fg) hover:bg-(--accent-hover) disabled:opacity-50">{creating ? m.common_creating() : m.common_create()}</button>
    </div>
  </div>
</Modal>

<!-- Rename -->
<Modal open={showEdit} title={m.profile_edit_title({ noun })} onclose={() => (showEdit = false)} maxWidth="max-w-md">
  <div class="space-y-4">
    <FormField label={m.common_name()}><TextInput bind:value={editName} /></FormField>
    <FormField label={m.common_description()}><TextInput bind:value={editDescription} placeholder={m.common_optional()} /></FormField>
    <div class="flex justify-end gap-2">
      <button onclick={() => (showEdit = false)} class="px-4 py-1.5 text-sm rounded-lg text-(--text-secondary) hover:text-(--text-primary)">{m.common_cancel()}</button>
      <button onclick={saveEdit} disabled={!editName.trim()} class="px-4 py-1.5 text-sm rounded-lg bg-(--accent) text-(--accent-fg) hover:bg-(--accent-hover) disabled:opacity-50">{m.common_save()}</button>
    </div>
  </div>
</Modal>

<ConfirmDialog
  open={!!confirmId}
  title={m.profile_delete_title({ noun })}
  message={m.profile_delete_body()}
  confirmLabel={m.common_delete()}
  destructive
  onconfirm={doDelete}
  oncancel={() => (confirmId = '')}
/>

<ConfirmDialog
  open={!!confirmDefault}
  title={m.profile_set_default()}
  message={promotionMessage}
  confirmLabel={m.profile_set_default()}
  onconfirm={() => confirmDefault && setDefault(confirmDefault)}
  oncancel={() => (confirmDefault = null)}
/>
