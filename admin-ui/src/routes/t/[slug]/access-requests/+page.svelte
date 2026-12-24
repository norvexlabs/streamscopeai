<script lang="ts">
  // What developers ask for, and the administrator's answer. An approval changes
  // the workspace's profile in the same step, so it is never a promise.
  import { onMount } from 'svelte';
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { REACH_LABELS, REQUEST_STATUS, askedFor, requestedSkill } from '#lib/accessRequests.js';
  import { formatDate, formatTimeAgo } from '#lib/formatters.js';
  import { useDirtyForm, usePagination, useTabState } from '#lib/hooks.svelte.js';
  import { isSingleFile } from '#lib/skills.js';
  import { firstNames } from '#lib/profileUsage.js';
  import { thref } from '#lib/tenant.js';
  import { toast } from '#lib/toast.svelte.js';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import EntityPicker, { type PickerItem } from '#lib/components/EntityPicker.svelte';
  import Pagination from '#lib/components/Pagination.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import SkillReviewModal from '#lib/components/skills/SkillReviewModal.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import TabbedPage from '#lib/components/page/TabbedPage.svelte';
  import type { components } from '#lib/generated/api-types.js';

  type Request = components['schemas']['AdminAccessRequest'];
  type Detail = components['schemas']['AccessRequestDetail'];
  type Approval = components['schemas']['NetworkApproval'];
  type AccessApproval = components['schemas']['AccessApproval'];

  const slug = $derived(page.params.slug ?? '');
  const TABS = [{ id: 'open', label: 'Pending' }, { id: 'answered', label: 'All' }] as const;
  type TabId = (typeof TABS)[number]['id'];
  const tab = useTabState<TabId>(TABS.map((t) => t.id), 'open');

  const pager = usePagination({ limit: 50 });
  let requests = $state<Request[]>([]);
  let loading = $state(true);
  let loadError = $state('');

  // Only the latest read lands.
  let reads = 0;
  async function load() {
    const read = ++reads;
    loading = true;
    loadError = '';
    const { data, error } = await adminApi.GET('/api/v1/admin/access-requests', {
      params: { query: { status: tab.current === 'open' ? 'open' : undefined, limit: pager.limit, offset: pager.offset } },
    });
    if (read !== reads) return;
    loading = false;
    if (error || !data) {
      loadError = extractError(error, 'Failed to load the access requests');
      return;
    }
    requests = pager.absorbOffset(data);
  }
  onMount(load);

  function show(next: TabId) {
    tab.current = next;
    pager.offset = 0;
    requests = [];
    void load();
  }

  // ── Answer ──
  const form = useDirtyForm();
  let opened = $state<Request | null>(null);
  let detail = $state<Detail | null>(null);
  let detailError = $state('');
  let decision = $state<'approve' | 'decline'>('approve');
  let how = $state<Approval['type']>('workspace');
  let presetName = $state('');
  let list = $state<PickerItem | null>(null);
  let answer = $state('');
  let saving = $state(false);
  let saveError = $state<string | null>(null);

  let installed = $state(false);
  let reviewing = $state(false);

  const review = $derived(detail?.review);
  const blocked = $derived(
    review?.kind === 'network' ? review.destinations.some((d) => d.blocked_by.length > 0) : review?.kind !== undefined && review.blocked,
  );
  const missing = $derived(
    decision === 'approve' && review?.kind === 'network' && ((how === 'preset' && !presetName.trim()) || (how === 'list' && !list)),
  );

  async function open(r: Request) {
    opened = r;
    detail = null;
    detailError = '';
    decision = 'approve';
    how = 'workspace';
    presetName = '';
    list = null;
    answer = '';
    installed = false;
    saveError = null;
    form.markClean();
    const { data, error } = await adminApi.GET('/api/v1/admin/access-requests/{id}', { params: { path: { id: r.id } } });
    if (opened?.id !== r.id) return;
    if (error || !data) detailError = extractError(error, 'Failed to load the request');
    else {
      detail = data;
      // As the profile has it now, so an approval of a new version keeps it.
      if (data.review.kind !== 'network') installed = data.review.installed;
    }
  }

  async function searchLists(search: string): Promise<PickerItem[]> {
    const { data } = await adminApi.GET('/api/v1/admin/destination-lists', { params: { query: { limit: 500 } } });
    const q = search.trim().toLowerCase();
    return (data?.items ?? [])
      .filter((l) => l.name.toLowerCase().includes(q))
      .map((l) => ({ id: l.id, label: l.name, sublabel: `used ${l.used_by.length} time${l.used_by.length === 1 ? '' : 's'}` }));
  }

  function approval(): AccessApproval {
    if (review?.kind === 'network') return { kind: 'network', how: networkApproval() };
    return { kind: review?.kind ?? 'skill', installed };
  }

  function networkApproval(): Approval {
    if (how === 'preset') return { type: 'preset', name: presetName.trim() };
    if (how === 'list' && list) return { type: 'list', list_id: list.id };
    return { type: 'workspace' };
  }

  async function send() {
    if (!opened || !detail) return;
    saving = true;
    saveError = null;
    const params = { path: { id: opened.id } };
    const { error } =
      decision === 'approve'
        ? await adminApi.POST('/api/v1/admin/access-requests/{id}/actions/approve', { params, body: { approval: approval(), profile_id: detail.profile_id, answer: answer.trim() } })
        : await adminApi.POST('/api/v1/admin/access-requests/{id}/actions/decline', { params, body: { answer: answer.trim() } });
    saving = false;
    if (error) {
      saveError = extractError(error, 'Failed to answer the request');
      return;
    }
    toast.success(decision === 'approve' ? 'Request approved' : 'Request declined');
    form.markClean();
    opened = null;
    await load();
  }
</script>

<TabbedPage
  title="Access requests"
  subtitle="What developers ask for with ssai request. An approval changes their workspace's profile at once; they get it at their next ssai run."
  tabs={[...TABS]}
  activeTab={tab.current}
  onTabChange={show}
>
  {#snippet children()}
    <div class="rounded-lg border border-(--border) bg-(--bg-card) overflow-hidden">
      {#if loadError}
        <div class="p-4"><FormError message={loadError} /></div>
      {:else if loading && requests.length === 0}
        <div class="divide-y divide-(--border)">
          {#each Array(3) as _, i (i)}<div class="px-4 py-3"><Skeleton variant="row" /></div>{/each}
        </div>
      {:else if requests.length === 0}
        <EmptyState
          title={tab.current === 'open' ? 'No pending request' : 'No request yet'}
          body="A developer sends one with ssai request: a destination the sandbox refuses, a skill or a local MCP server."
        />
      {:else}
        <div class="divide-y divide-(--border)">
          {#each requests as r (r.id)}
            <div class="px-4 py-3 flex items-center justify-between gap-4" data-testid="access-request-row">
              <div class="min-w-0">
                <p class="text-sm font-medium text-(--text-primary) break-all">{askedFor(r.content)}</p>
                <p class="text-xs text-(--text-secondary) mt-0.5">
                  {r.user_email} · {r.workspace_name} · <span title={formatDate(r.created_at)}>{formatTimeAgo(r.created_at)}</span>
                  {#if r.also_asked > 0}· {r.also_asked} other{r.also_asked === 1 ? '' : 's'} asked the same{/if}
                </p>
                <p class="text-xs text-(--text-primary) mt-0.5 wrap-break-word">“{r.reason}”</p>
                {#if r.answer}<p class="text-xs text-(--text-secondary) mt-0.5 wrap-break-word">Answer: {r.answer}</p>{/if}
              </div>
              <div class="flex items-center gap-3 shrink-0">
                {#if r.status === 'open'}
                  <button type="button" onclick={() => open(r)} class="text-xs text-(--accent) hover:underline">Review</button>
                {:else}
                  <StatusChip {...REQUEST_STATUS[r.status]} />
                {/if}
              </div>
            </div>
          {/each}
        </div>
      {/if}
    </div>
    <Pagination state={pager} onchange={load} itemsShown={requests.length} />
  {/snippet}
</TabbedPage>

<FormModal
  open={opened !== null}
  title="Asked by {opened?.user_email ?? ''}"
  {form}
  {saving}
  error={saveError ?? detailError}
  saveLabel={decision === 'approve' ? 'Approve' : 'Decline'}
  saveDisabled={!detail || missing}
  saveDisabledHint={how === 'preset' ? 'Give the network profile a name' : 'Choose a list'}
  onclose={() => (opened = null)}
  onsave={send}
>
  {#if !detail}
    {#if !detailError}<Skeleton variant="card" />{/if}
  {:else}
    <div class="space-y-4">
      {#if detail.reason}<p class="text-sm text-(--text-primary) wrap-break-word">“{detail.reason}”</p>{/if}
      {#if detail.review.kind === 'network'}
        <ul class="divide-y divide-(--border) border border-(--border) rounded-lg">
          {#each detail.review.destinations as d (d.entry)}
            <li class="px-3 py-2 text-xs">
              <span class="font-mono text-(--text-primary) break-all">{d.entry}</span>
              <span class="text-(--text-secondary)"> · {REACH_LABELS[d.reach]}{d.already_allowed ? ' · allowed already' : ''}</span>
              {#if d.blocked_by.length > 0}<p class="text-(--warning-text)">Blocked by {d.blocked_by.join(', ')}</p>{/if}
            </li>
          {/each}
        </ul>
        {#if blocked}
          <FormError severity="warning" message="A block wins over an approval: take the entry out of the list that blocks it, under Destinations, or it stays refused." />
        {/if}
      {:else if detail.review.kind === 'skill' && detail.content.kind === 'skill'}
        <div class="border border-(--border) rounded-lg px-3 py-2 text-xs space-y-1">
          <p class="text-(--text-primary) font-medium">{detail.content.name}</p>
          <p class="text-(--text-secondary) wrap-break-word">{detail.content.description}</p>
          <p class="text-(--text-secondary)">
            {detail.content.file_count} file{detail.content.file_count === 1 ? '' : 's'}{detail.content.has_scripts ? ', with scripts' : ''}, sent from the developer's machine
          </p>
          {#if detail.review.version_id}
            <button type="button" onclick={() => (reviewing = true)} class="text-(--accent) hover:underline">Read its files</button>
          {/if}
        </div>
        {#if detail.review.replaces_source}
          <FormError severity="warning" message="The profile approves a skill of this name from {detail.review.replaces_source}. Approving this one takes its place, and later versions from there are no longer offered." />
        {/if}
        {#if blocked}
          <FormError severity="warning" message="This skill is blocked. A block wins over an approval: remove it under Skills & local MCP → Blocked, or it stays refused." />
        {/if}
      {:else if detail.review.kind === 'local_server'}
        <div class="border border-(--border) rounded-lg px-3 py-2 text-xs space-y-1">
          <p class="font-mono text-(--text-primary) break-all">{detail.review.command_line}</p>
          {#if detail.content.kind === 'local_server' && detail.content.launch.env?.length}
            <p class="text-(--text-secondary) break-all">
              With values each developer fills in: <span class="font-mono text-(--text-primary)">{detail.content.launch.env.map((v) => v.name).join(', ')}</span>
            </p>
          {/if}
          <p class="text-(--text-secondary)">
            {detail.review.server_id ? 'One of your local MCP servers already starts this way.' : `Approving adds it to your local MCP servers, as ${detail.review.slug}.`}
          </p>
        </div>
        {#if blocked}
          <FormError severity="warning" message="This server is blocked. A block wins over an approval: remove it under Skills & local MCP → Blocked, or it stays refused." />
        {:else if detail.review.switched_off}
          <FormError severity="warning" message="That server is switched off: switch it on under Skills & local MCP → MCP library, or nobody gets it." />
        {/if}
      {/if}

      <FormField label="Answer" for="request-decision">
        <SelectInput id="request-decision" bind:value={decision} onchange={form.markDirty}>
          <option value="approve">Approve</option>
          <option value="decline">Decline</option>
        </SelectInput>
      </FormField>

      {#if decision === 'approve'}
        {#if detail.review.kind === 'network'}
        <FormField label="Allow it" for="request-how">
          <SelectInput id="request-how" bind:value={how} onchange={form.markDirty}>
            <option value="workspace">For every run of the workspace</option>
            <option value="preset">Only in a network profile the developer chooses</option>
            <option value="list">In an existing destination list</option>
          </SelectInput>
        </FormField>
        {#if how === 'preset'}
          <FormField label="Name of the network profile" for="request-preset" help="The developer starts with ssai run --network and this name, which must be a new one.">
            <TextInput id="request-preset" bind:value={presetName} oninput={form.markDirty} mono placeholder="deploy" />
          </FormField>
        {:else if how === 'list'}
          <FormField label="List" help="Everything that uses the list then reaches these destinations.">
            <EntityPicker label="Destination list" search={searchLists} bind:value={list} onselect={form.markDirty} />
          </FormField>
        {/if}
        {:else if detail.content.kind === 'skill' && isSingleFile(detail.content.name)}
          <p class="text-xs text-(--text-secondary)">It is one file, not a folder: it is approved where a project has it, and is not installed for everyone.</p>
        {:else}
          <ToggleSetting bind:value={installed} onValueChange={form.markDirty} label="Install it for everyone" description="Written on each developer's machine by ssai sync. Otherwise each one chooses it." />
        {/if}
        <p class="text-xs text-(--text-secondary)">
          This changes the profile <a href={thref(slug, `/${detail.review.kind === 'network' ? 'client-access' : 'skills'}/profiles/${detail.profile_id}`)} class="text-(--accent) hover:underline">{detail.profile_name}</a>.
          {#if detail.other_workspaces.length > 0}
            It is also used by {firstNames(detail.other_workspaces.map((w) => w.name))}: they get it too.
          {/if}
        </p>
      {/if}

      <FormField label="Message to the developer" for="request-answer" help={decision === 'decline' ? 'Optional. Say why, or what to do instead.' : 'Optional.'}>
        <TextInput id="request-answer" bind:value={answer} oninput={form.markDirty} maxlength={500} />
      </FormField>
    </div>
  {/if}
</FormModal>

{#if reviewing && detail?.review.kind === 'skill' && detail.review.version_id && detail.content.kind === 'skill'}
  <SkillReviewModal
    skill={requestedSkill(detail.content, detail.review.version_id, detail.created_at)}
    compare={detail.review.approved_version_id ?? undefined}
    onclose={() => (reviewing = false)}
  />
{/if}
