<script lang="ts">
  // One request's own page, on both planes: its line as the lists show it, then
  // its data, what was found in it, and its content. A request is a fact: it is
  // read once, and never changes.
  import { untrack } from 'svelte';
  import { page } from '$app/state';
  import { afterNavigate, goto } from '$app/navigation';
  import { NO_OPTIONS, type AuditOptions, type BrowsePlane } from '#lib/browse/planes.js';
  import { useOneRequest } from '#lib/browse/oneRequest.svelte.js';
  import { activityOfRow, auditHref } from '#lib/deeplinks.js';
  import { pageHidden } from '#lib/portalPages.svelte.js';
  import { setPortalWorkspace, setSelfScoped } from '#lib/selfScoped.js';
  import { scopeHref } from '#lib/tenant.js';
  import AuditRowCard from '#lib/components/audit/AuditRowCard.svelte';
  import AuditRowDetail from '#lib/components/audit/AuditRowDetail.svelte';
  import DiffPanel, { type DiffDetail } from '#lib/components/browse/DiffPanel.svelte';
  import ViewHead from '#lib/components/browse/ViewHead.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import { m } from '#lib/paraglide/messages.js';

  let { plane, requestId }: { plane: BrowsePlane; requestId: string } = $props();

  // svelte-ignore state_referenced_locally
  const p = plane;
  if (p.portal) setSelfScoped(true);

  const viewedWorkspace = () => page.url.searchParams.get('workspace_id') ?? undefined;
  setPortalWorkspace(viewedWorkspace);
  const scoped = (href: string) => scopeHref(page.params.slug ?? '', page.url.pathname, href);

  // Back to the list as it was left, its filters with it.
  let list = $state<string | null>(null);
  afterNavigate(({ from }) => {
    if (from?.route.id?.endsWith('/audit')) list = from.url.pathname + from.url.search;
  });
  const back = $derived(list ?? scoped(auditHref({ workspace_id: viewedWorkspace() })));

  const request = useOneRequest(p);
  const row = $derived(request.row);
  let options = $state.raw<Pick<AuditOptions, 'apps' | 'qosClassNames'>>(NO_OPTIONS);
  let diff = $state<DiffDetail | null>(null);

  $effect(() => {
    const id = requestId;
    untrack(() => void request.read(id, 'all', viewedWorkspace()));
  });
  // Names alone: without them the page shows the ids.
  void untrack(() => p.options()).then(({ data }) => (options = data ?? options), () => {});

  const explore = $derived.by(() => {
    if (!row || pageHidden('activity', page.data)) return undefined;
    const href = activityOfRow(row, p.activity, viewedWorkspace());
    return href && scoped(href);
  });
  const ofUser = p.portal ? undefined : (email: string) => void goto(scoped(auditHref({ user_email: email }) /* drilldown-ok: a request's user, no figure */));
</script>

<div class="card overflow-hidden" data-testid="request-view">
  <ViewHead title={m.audit_detail_request()} back={{ href: back, label: m.browse_request_back() }} />
  {#if row}
    {#key row.request_id}
      <AuditRowCard {row} {explore} onFilterUser={ofUser} />
      <div class="px-5 py-4">
        <AuditRowDetail {row} apps={options.apps} qosClassNames={options.qosClassNames} onfilteruser={ofUser} ondiff={(d) => (diff = d)} />
      </div>
    {/key}
  {:else if request.gone}
    <EmptyState title={m.audit_request_gone_title()} body={m.activity_detail_gone()} />
  {:else if request.problem}
    <div class="p-5"><ReadFailure title={m.activity_detail_err()} error={request.problem} onretry={() => void request.read(requestId, 'all', viewedWorkspace())} /></div>
  {:else}
    <div class="p-5"><Skeleton variant="text" count={6} /></div>
  {/if}
</div>

<DiffPanel {diff} onclose={() => (diff = null)} />
