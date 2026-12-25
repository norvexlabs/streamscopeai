<script lang="ts">
  /**
   * How much a workspace's developers do alone: the level its settings add up
   * to, each line of it, and the lines that no longer fit it. Choosing a level
   * writes the workspace's two profiles, which other workspaces can be on, so
   * it first says what changes and where.
   */
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import { changesTo, LEVELS, levelLabel, LINE_LABELS, valueLabel, type AccessLevel, type WorkspaceAccessLevel } from '#lib/accessLevel.js';
  import { thref } from '#lib/tenant.js';
  import { toast } from '#lib/toast.svelte.js';
  import FormError from '#lib/components/forms/FormError.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import PersonalKeys from '#lib/components/clients/PersonalKeys.svelte';
  import SegmentedControl from '#lib/components/forms/SegmentedControl.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';

  interface Props {
    slug: string;
    workspaceId: string;
    /** Loaded again when this changes: a grant or a profile changed beside it. */
    version: unknown;
    /** After a level was saved. */
    onchanged: () => void;
  }
  let { slug, workspaceId, version, onchanged }: Props = $props();

  let current = $state<WorkspaceAccessLevel | null>(null);
  let loadError = $state('');
  let loadGen = 0;
  let shown = $state<AccessLevel>('balanced');
  let choosing = $state<AccessLevel | null>(null);
  let saving = $state(false);
  let saveError = $state('');

  const explained = $derived(LEVELS.find((l) => l.value === current?.level)?.explained ?? '');
  const noPersonalKeys = $derived(current?.lines.some((l) => l.line === 'personal_keys' && l.value === 'refused') ?? false);
  const changedLines = $derived(current?.lines.filter((l) => l.changed) ?? []);
  const changes = $derived(choosing && current ? changesTo(choosing, current.lines) : []);
  const confirmLabel = $derived(
    current && current.other_workspaces.length > 0 ? `Change ${current.other_workspaces.length + 1} workspaces` : 'Set this level',
  );
  const turnsEnforceOn = $derived(choosing === 'by_request' && current?.requirement !== 'enforce');

  $effect(() => {
    void version;
    void load(workspaceId);
  });

  async function load(id: string) {
    const gen = ++loadGen;
    const { data, error } = await adminApi.GET('/api/v1/admin/workspaces/{id}/access-level', { params: { path: { id } } });
    if (gen !== loadGen) return;
    if (error) {
      current = null;
      loadError = extractError(error, 'Failed to load the access level');
      return;
    }
    loadError = '';
    current = data ?? null;
    shown = current?.level ?? 'balanced';
  }

  function ask(level: AccessLevel) {
    // The choice stays on what is stored until it is saved.
    shown = current?.level ?? 'balanced';
    saveError = '';
    choosing = level;
  }

  async function save() {
    if (!choosing || !current) return;
    saving = true;
    saveError = '';
    const level = choosing;
    const { data, error } = await adminApi.PUT('/api/v1/admin/workspaces/{id}/access-level', {
      params: { path: { id: workspaceId } },
      body: { level, revision: current.revision },
    });
    saving = false;
    if (error) {
      saveError = extractError(error, 'Failed to save the access level');
      // The dialog then says what the change is from here.
      if (extractErrorCode(error) === 'profile_changed') await load(workspaceId);
      return;
    }
    loadGen++;
    current = data ?? null;
    shown = current?.level ?? level;
    choosing = null;
    toast.success(`Access level: ${levelLabel(level)}`);
    onchanged();
  }
</script>

<section class="card p-4 space-y-4" data-testid="access-level">
  <div class="flex flex-wrap items-start justify-between gap-3">
    <div class="min-w-0">
      <h3 class="text-sm font-semibold text-(--text-primary)">Access level</h3>
      <p class="text-xs text-(--text-secondary) mt-0.5">{current ? explained : 'How much developers do alone, and what they ask you for.'}</p>
    </div>
    {#if current}
      <SegmentedControl label="Access level" bind:value={shown} options={LEVELS} onchange={ask} />
    {/if}
  </div>

  {#if loadError}
    <p class="text-sm text-(--text-secondary)">
      {loadError}
      <button type="button" onclick={() => void load(workspaceId)} class="text-(--accent) hover:underline">Retry</button>
    </p>
  {:else if !current}
    <Skeleton count={7} />
  {:else}
    <ul class="divide-y divide-(--border)">
      {#each current.lines as l (l.line)}
        <li class="py-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs" data-testid="access-line-{l.line}">
          <span class="w-40 shrink-0 text-(--text-primary)">{LINE_LABELS[l.line]}</span>
          <span class="flex-1 min-w-48 text-(--text-secondary)">
            {valueLabel(l)}
            {#if l.line === 'network_profiles' && l.value === 'own_shown'}
              <a class="text-(--accent) hover:underline" href={thref(slug, `/admin-audit?tab=portal&action=portal_network_profile.use&workspace_ids=${workspaceId}`)}>See the ones used</a>
            {/if}
          </span>
          {#if l.changed}<TagBadge color="amber">Changed from {levelLabel(current.level)}</TagBadge>{/if}
        </li>
      {/each}
      <li class="py-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs">
        <span class="w-40 shrink-0 text-(--text-primary)">Budgets and limits</span>
        <span class="flex-1 min-w-48 text-(--text-secondary)">Always asked for, at every level</span>
      </li>
    </ul>
    {#if noPersonalKeys}<PersonalKeys profileId={current.client_access.id} version={current} />{/if}
    <p class="text-xs text-(--text-secondary)">
      A developer can never ask for a change of the sandbox, tool or guardrail rules. Change one line in the profiles
      <a class="text-(--accent) hover:underline" href={thref(slug, `/client-access/profiles/${current.client_access.id}`)}>{current.client_access.name} (Portal & clients)</a>
      and
      <a class="text-(--accent) hover:underline" href={thref(slug, `/skills/profiles/${current.skills_mcp.id}`)}>{current.skills_mcp.name} (Skills & local MCP)</a>,
      or in the lists below.
      {#if changedLines.length > 0}
        <button type="button" class="text-(--accent) hover:underline" onclick={() => ask(current?.level ?? 'balanced')}
        >Set every line to {levelLabel(current.level)}</button>
      {/if}
    </p>
  {/if}
</section>

<Modal
  open={choosing !== null}
  title={choosing ? `Set the access level to ${levelLabel(choosing)}` : ''}
  onclose={() => (choosing = null)}
  maxWidth="max-w-lg"
  autoFocus="close-button"
>
  {#if choosing && current}
    <div class="space-y-4 text-sm text-(--text-secondary)">
      {#if changes.length > 0}
        <ul class="space-y-1.5" data-testid="access-changes">
          {#each changes as c (c.line)}
            <li><span class="text-(--text-primary)">{LINE_LABELS[c.line]}</span>: {c.to}</li>
          {/each}
        </ul>
      {:else}
        <p>Every line is set this way already.</p>
      {/if}
      {#if choosing === 'by_user'}
        <p>This workspace is granted what exists today. A provider or a server you add later is not granted by itself.</p>
      {/if}
      {#if choosing === 'by_request'}
        <div class="space-y-1.5" data-testid="access-stops">
          <p class="text-(--text-primary)">What stops working</p>
          <ul class="list-disc pl-5 space-y-1">
            {#if turnsEnforceOn}
              <li>Tools started without <code>ssai run</code>, and IDE extensions: the sandbox goes to Enforce</li>
              <li>Apps that send each person's own sign-in</li>
              <li>The MCP servers of FreeHand and Open Code Review</li>
            {/if}
            <li>Making an API key in the portal, or for a member. The keys people have keep working: you can revoke them here afterwards</li>
            <li>A provider key of the developer's own, set up by <code>ssai</code></li>
          </ul>
          <p>An MCP server reached with its own sign-in still works outside the sandbox. Service accounts do not change.</p>
        </div>
      {:else if current.requirement === 'enforce'}
        <p>The sandbox stays at Enforce. You can lower it in the Portal & clients profile afterwards.</p>
      {/if}
      {#if current.other_workspaces.length > 0}
        <div class="space-y-1.5" data-testid="access-others">
          <p class="text-(--text-primary)">
            {current.other_workspaces.length === 1 ? 'Another workspace shares these profiles and changes' : `${current.other_workspaces.length} other workspaces share these profiles and change`} too:
          </p>
          <ul class="list-disc pl-5 max-h-40 overflow-y-auto">
            {#each current.other_workspaces as w (w.id)}<li>{w.name}</li>{/each}
          </ul>
          <p>To change this workspace alone, first give it profiles of its own, in the pickers below.</p>
        </div>
      {/if}
      <FormError message={saveError} />
    </div>
  {/if}
  {#snippet footer()}
    <div class="flex items-center justify-end gap-2">
      <button
        type="button"
        onclick={() => (choosing = null)}
        class="px-4 py-2 text-sm border border-(--border) rounded-lg hover:bg-(--bg-elevated) transition-colors"
      >Cancel</button>
      <!-- Not `disabled` while it saves: that takes the focus out of the dialog. -->
      <button type="button" class="btn-primary" aria-disabled={saving} onclick={() => { if (!saving) void save(); }}>
        {saving ? 'Saving…' : confirmLabel}
      </button>
    </div>
  {/snippet}
</Modal>
