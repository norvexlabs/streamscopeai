<script lang="ts">
  // What developers ask for, and the administrator's answer. An approval changes
  // the workspace's profile in the same step, so it is never a promise.
  import { onMount } from 'svelte';
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { accountingCurrency } from '#lib/currency.svelte.js';
  import { REACH_LABELS, REQUEST_STATUS, alsoOpens, askedFor, offeredFor, proposed, requestedSkill } from '#lib/accessRequests.js';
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
  /** What is given for a request by name. */
  let choice = $state('');
  let reviewing = $state(false);

  const review = $derived(detail?.review);
  const blocked = $derived(
    review !== undefined && ('destinations' in review ? review.destinations.some((d) => d.blocked_by.length > 0) : 'blocked' in review && review.blocked),
  );
  const offered = $derived(review ? offeredFor(review) : null);
  /** It is for the person who asks alone. */
  const personal = $derived(review?.kind === 'limit' || review?.kind === 'automation_key');
  const chosen = $derived(offered?.find((o) => o.id === choice));
  const GIVES = {
    model: { label: 'LLM provider', none: 'You have no LLM provider yet: add one under LLM providers.', unknown: 'No provider has a model of this name.' },
    mcp_server: { label: 'MCP server', none: 'You have no MCP server yet: add one under MCP servers.', unknown: 'No MCP server has this name or address.' },
    client: { label: 'AI client', none: 'You have no AI client.', unknown: 'No client has this name.' },
  };
  const gives = $derived(review && review.kind in GIVES ? GIVES[review.kind as keyof typeof GIVES] : null);
  const missing = $derived(
    decision === 'approve' &&
      ((review?.kind === 'network' && ((how === 'preset' && !presetName.trim()) || (how === 'list' && !list))) ||
        (review?.kind === 'network_profile' && (!presetName.trim() || review.refusal !== null)) ||
        (offered !== null && !chosen)),
  );
  const missingHint = $derived.by(() => {
    if (review?.kind === 'network_profile' && review.refusal) return 'This profile cannot be offered as it is';
    if (gives) return `Choose the ${gives.label}`;
    return review?.kind === 'network' && how === 'list' ? 'Choose a list' : 'Give the network profile a name';
  });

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
    choice = '';
    saveError = null;
    form.markClean();
    const { data, error } = await adminApi.GET('/api/v1/admin/access-requests/{id}', { params: { path: { id: r.id } } });
    if (opened?.id !== r.id) return;
    if (error || !data) detailError = extractError(error, 'Failed to load the request');
    else {
      detail = data;
      // As the profile has it now, so an approval of a new version keeps it.
      if ('installed' in data.review) installed = data.review.installed;
      choice = proposed(offeredFor(data.review) ?? []);
      if (data.content.kind === 'network_profile') presetName = data.content.name;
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
    if (review?.kind === 'model') return { kind: 'model', provider_id: choice };
    if (review?.kind === 'mcp_server') return { kind: 'mcp_server', server_id: choice };
    if (review?.kind === 'client') return { kind: 'client', client_id: choice };
    if (review?.kind === 'network_profile') return { kind: 'network_profile', name: presetName.trim() };
    if (review?.kind === 'limit' || review?.kind === 'automation_key') return { kind: review.kind };
    return { kind: review?.kind === 'local_server' ? 'local_server' : 'skill', installed };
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
  subtitle="What developers ask for, in the terminal or in the portal. An approval applies at once."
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
          body="A developer sends one with ssai request: a destination the sandbox refuses, a skill, a model, an MCP server, a higher limit."
        />
      {:else}
        <div class="divide-y divide-(--border)">
          {#each requests as r (r.id)}
            <div class="px-4 py-3 flex items-center justify-between gap-4" data-testid="access-request-row">
              <div class="min-w-0">
                <p class="text-sm font-medium text-(--text-primary) break-all">{askedFor(r.content, accountingCurrency())}</p>
                <p class="text-xs text-(--text-secondary) mt-0.5">
                  {r.user_email} · {r.workspace_name} · <span title={formatDate(r.created_at)}>{formatTimeAgo(r.created_at)}</span>
                  {#if r.also_asked > 0}· {r.also_asked} other{r.also_asked === 1 ? '' : 's'} asked the same{/if}
                </p>
                {#if r.reason}<p class="text-xs text-(--text-primary) mt-0.5 wrap-break-word">“{r.reason}”</p>{/if}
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
  saveDisabledHint={missingHint}
  onclose={() => (opened = null)}
  onsave={send}
>
  {#if !detail}
    {#if !detailError}<Skeleton variant="card" />{/if}
  {:else}
    <div class="space-y-4">
      {#if detail.reason}<p class="text-sm text-(--text-primary) wrap-break-word">“{detail.reason}”</p>{/if}
      {#if gives || personal}
        <p class="text-sm text-(--text-primary) font-medium break-all">{askedFor(detail.content, accountingCurrency())}</p>
      {/if}
      {#if detail.content.kind === 'network_profile'}
        {const doc = $derived(detail.content.document)}
        <div class="text-xs text-(--text-secondary) space-y-1">
          <p class="text-sm text-(--text-primary) font-medium">{askedFor(detail.content, accountingCurrency())}</p>
          {#if doc.description}<p class="wrap-break-word">{doc.description}</p>{/if}
          <p>{doc.extends ? `Builds on ${doc.extends}, and adds:` : 'Builds on no other profile. It allows only:'}</p>
          {#if doc.allow_lists?.length}<p>Allows the lists <span class="font-mono text-(--text-primary)">{doc.allow_lists.join(', ')}</span></p>{/if}
          {#if doc.block_lists?.length}<p>Blocks the lists <span class="font-mono text-(--text-primary)">{doc.block_lists.join(', ')}</span></p>{/if}
          {#if doc.block?.length}<p class="break-all">Blocks <span class="font-mono text-(--text-primary)">{doc.block.join(', ')}</span></p>{/if}
        </div>
      {/if}
      {#if 'destinations' in detail.review && detail.review.destinations.length > 0}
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
        {#if detail.review.kind === 'limit' && detail.content.kind === 'limit'}
          {const { current, pool } = $derived(detail.review)}
          <p class="text-xs text-(--text-secondary)" data-testid="limit-now">
            They have {current?.toLocaleString('en') ?? 'no limit'} now. The whole workspace has {pool?.toLocaleString('en') ?? 'no limit'}. Their other limits stay as they are.
          </p>
          {#if pool != null && detail.content.amount > pool}
            <FormError severity="warning" message="This is more than the whole workspace has, which still applies: raise the workspace's limit too, or they get at most that." />
          {/if}
          {#if current == null}
            <FormError severity="warning" message="An approval sets a limit where they have none." />
          {/if}
        {:else if detail.review.kind === 'automation_key'}
          <p class="text-xs text-(--text-secondary)">
            An approval makes a service account of this name in the workspace, as a plain member. {detail.user_email} takes its key once, in the portal, and it stops working after the days asked. You never see it. The account stays under Service accounts until you remove it.
          </p>
        {:else if detail.review.kind === 'network'}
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
        {:else if gives && offered}
          {#if offered.length === 0}
            <FormError severity="warning" message={gives.none} />
          {:else}
            <FormField label={gives.label} for="request-choice" help={offered.some((o) => o.asked) ? undefined : `${gives.unknown} Choose what fits, or decline and say what to use.`}>
              <SelectInput id="request-choice" bind:value={choice} onchange={form.markDirty}>
                <option value="" disabled>Choose</option>
                {#each offered as o (o.id)}
                  <option value={o.id}>{o.name}{o.asked ? ' (asked for)' : ''}{o.granted ? ' (they have it)' : ''}</option>
                {/each}
              </SelectInput>
            </FormField>
          {/if}
          {#if chosen?.granted}
            <FormError severity="warning" message="The workspace has it already: an approval changes nothing. Tell the developer how to use it." />
          {:else if chosen && detail.content.kind === 'model' && alsoOpens(chosen, detail.content.name)}
            <p class="text-xs text-(--text-secondary) wrap-break-word" data-testid="also-opens">A provider is given whole. It also opens {alsoOpens(chosen, detail.content.name)}.</p>
          {/if}
        {:else if detail.review.kind === 'network_profile'}
          {#if detail.review.refusal}
            <FormError message="It cannot be offered as it is: {detail.review.refusal}" />
          {:else}
            <FormField label="Name of the network profile" for="request-profile" help={detail.review.name_taken ? 'This name is taken: give it another one.' : 'The developer starts with ssai run --network and this name.'}>
              <TextInput id="request-profile" bind:value={presetName} oninput={form.markDirty} mono />
            </FormField>
          {/if}
        {:else if detail.content.kind === 'skill' && isSingleFile(detail.content.name)}
          <p class="text-xs text-(--text-secondary)">It is one file, not a folder: it is approved where a project has it, and is not installed for everyone.</p>
        {:else}
          <ToggleSetting bind:value={installed} onValueChange={form.markDirty} label="Install it for everyone" description="Written on each developer's machine by ssai sync. Otherwise each one chooses it." />
        {/if}
        <p class="text-xs text-(--text-secondary)">
          {#if personal}
            Only {detail.user_email} gets it.
          {:else if detail.profile_id}
            This changes the profile <a href={thref(slug, `/${'installed' in detail.review ? 'skills' : 'client-access'}/profiles/${detail.profile_id}`)} class="text-(--accent) hover:underline">{detail.profile_name}</a>.
          {:else}
            Everyone in the workspace {detail.workspace_name} gets it.
          {/if}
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
