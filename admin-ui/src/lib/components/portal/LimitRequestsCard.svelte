<script lang="ts">
  /**
   * Portal Team — the limits the members of a workspace ask its manager for.
   * Nothing waits: no card. An amount above the workspace's own limit is an
   * administrator's to give; the server refuses it too.
   */
  import { portalApi } from '#lib/portal-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import { accountingCurrency } from '#lib/currency.svelte.js';
  import { formatDate, formatTimeAgo } from '#lib/formatters.js';
  import { onRefresh, useDirtyForm } from '#lib/hooks.svelte.js';
  import { askedText, type LimitMetric } from '#lib/portalAccess.js';
  import { m } from '#lib/paraglide/messages.js';
  import { toast } from '#lib/toast.svelte.js';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import type { components } from '#lib/generated/api-types.js';

  type Request = components['schemas']['MemberLimitRequest'];

  let { workspaceId, pool, onapproved }: {
    workspaceId: string;
    /** What the whole workspace has; `null`: no limit. */
    pool: Record<LimitMetric, number | null>;
    onapproved: () => void;
  } = $props();

  let requests = $state<Request[]>([]);
  let loadError = $state('');
  const form = useDirtyForm();
  let answering = $state<{ request: Request; approve: boolean } | null>(null);
  let answer = $state('');
  let saving = $state(false);
  let saveError = $state<string | null>(null);

  // Only the latest read lands; one that fails keeps the rows shown.
  let reads = 0;
  async function load(ws: string) {
    const read = ++reads;
    try {
      const all = await fetchAllPages<Request>((offset, limit) =>
        portalApi.GET('/api/v1/portal/workspaces/{id}/access-requests', { params: { path: { id: ws }, query: { limit, offset } } }));
      if (read !== reads) return;
      loadError = '';
      requests = all;
    } catch (e: unknown) {
      if (read === reads) loadError = extractError(e);
    }
  }
  $effect(() => {
    requests = [];
    loadError = '';
    answering = null;
    void load(workspaceId);
  });
  onRefresh(() => void load(workspaceId));

  function above(content: Request['content']): boolean {
    if (content.kind !== 'limit') return true;
    const cap = pool[content.metric];
    return cap !== null && content.amount > cap;
  }

  function open(request: Request, approve: boolean) {
    answering = { request, approve };
    answer = '';
    saveError = null;
    form.markClean();
  }

  async function send() {
    if (!answering) return;
    saving = true;
    saveError = null;
    const { request, approve } = answering;
    const init = { params: { path: { id: workspaceId, rid: request.id } }, body: { answer: answer.trim() } };
    const { error } = approve
      ? await portalApi.POST('/api/v1/portal/workspaces/{id}/access-requests/{rid}/actions/approve', init)
      : await portalApi.POST('/api/v1/portal/workspaces/{id}/access-requests/{rid}/actions/decline', init);
    saving = false;
    if (error) {
      saveError = extractError(error, m.portal_team_requests_err_answer());
      return;
    }
    toast.success(approve ? m.portal_team_requests_approved() : m.portal_team_requests_declined());
    form.markClean();
    answering = null;
    await load(workspaceId);
    if (approve) onapproved();
  }
</script>

{#if loadError}
  <div class="mt-6"><ReadFailure title={m.portal_team_requests_err()} error={loadError} onretry={() => void load(workspaceId)} /></div>
{/if}
{#if requests.length > 0}
  <section class="mt-6 space-y-3" data-testid="team-requests">
    <div class="space-y-1">
      <h2 class="text-sm font-semibold text-(--text-primary)">{m.portal_team_requests()}</h2>
      <p class="text-xs text-(--text-secondary)">{m.portal_team_requests_blurb()}</p>
    </div>
    <ListCard empty={false} emptyTitle="" label={m.portal_team_requests()}>
      {#each requests as r (r.id)}
        {const high = $derived(above(r.content))}
        <ListRow testid="team-request" name={askedText(r.content, accountingCurrency())}>
          {#snippet about()}
            <p class="mt-0.5 text-xs text-(--text-secondary) wrap-break-word">
              {r.user_email} · <span title={formatDate(r.created_at)}>{formatTimeAgo(r.created_at)}</span> {#if r.reason}· {r.reason}{/if}
            </p>
            {#if high}<p class="mt-0.5 text-xs text-(--warning-text)">{m.portal_team_requests_above()}</p>{/if}
          {/snippet}
          {#snippet actions()}
            {#if !high}
              <button type="button" onclick={() => open(r, true)} class="btn-secondary">{m.portal_team_requests_approve()}</button>
            {/if}
            <button type="button" onclick={() => open(r, false)} class="text-xs text-(--accent) hover:underline">{m.portal_team_requests_decline()}</button>
          {/snippet}
        </ListRow>
      {/each}
    </ListCard>
  </section>
{/if}

<FormModal
  open={answering !== null}
  title={answering ? (answering.approve ? m.portal_team_requests_approve_title : m.portal_team_requests_decline_title)({ email: answering.request.user_email }) : ''}
  {form}
  {saving}
  error={saveError}
  saveLabel={answering?.approve ? m.portal_team_requests_approve() : m.portal_team_requests_decline()}
  onclose={() => (answering = null)}
  onsave={send}
>
  {#if answering}
    <p class="text-sm text-(--text-primary) mb-4">{askedText(answering.request.content, accountingCurrency())}</p>
    <FormField label={m.portal_team_requests_answer()} for="limit-answer">
      <TextInput id="limit-answer" bind:value={answer} oninput={form.markDirty} maxlength={500} />
    </FormField>
  {/if}
</FormModal>
