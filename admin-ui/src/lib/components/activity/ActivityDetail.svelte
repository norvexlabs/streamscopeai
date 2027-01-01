<script lang="ts">
  // What opens beside the explorer's list: one request's detail or one
  // session's conversation, each read when it opens.
  import { untrack } from 'svelte';
  import type { BrowsePlane } from '#lib/browse/planes.js';
  import { isKnownKind } from '#lib/activity/kinds.js';
  import type { Ev } from '#lib/activity/model.js';
  import { useOneRequest } from '#lib/browse/oneRequest.svelte.js';
  import AuditRowDetail from '#lib/components/audit/AuditRowDetail.svelte';
  import DiffPanel, { type DiffDetail } from '#lib/components/browse/DiffPanel.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import { m } from '#lib/paraglide/messages.js';

  interface Props {
    plane: BrowsePlane;
    request: Ev;
    apps: Map<string, { name?: string }>;
    workspaceId: string | undefined;
  }

  let { plane, request, apps, workspaceId }: Props = $props();

  // svelte-ignore state_referenced_locally
  const read = useOneRequest(plane);
  const row = $derived(read.row);
  let diff = $state<DiffDetail | null>(null);

  function open({ id, kind }: Ev) {
    // A newer gateway's kind: this build has no view of its detail.
    if (isKnownKind(kind)) void read.read(id, kind, workspaceId);
    else read.refuse(m.activity_detail_unknown());
  }
  $effect(() => {
    const asked = request;
    untrack(() => open(asked));
  });
</script>

{#if row}
  {#key row.request_id}
    <AuditRowDetail {row} {apps} ondiff={(d) => (diff = d)} besideSession />
  {/key}
{:else if read.problem && isKnownKind(request.kind)}
  <ReadFailure title={m.activity_detail_err()} error={read.problem} onretry={() => open(request)} />
{:else if read.gone || read.problem}
  <p class="py-6 text-center text-sm text-(--text-secondary)">{read.problem || m.activity_detail_gone()}</p>
{:else}
  <Skeleton variant="text" />
{/if}

<DiffPanel {diff} onclose={() => (diff = null)} />
