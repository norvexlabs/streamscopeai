<script lang="ts">
  // What opens beside the explorer's list: one request's detail or one
  // session's conversation, each read when it opens.
  import { untrack } from 'svelte';
  import type { AuditLogRow } from '#lib/api-types.js';
  import type { BrowsePlane } from '#lib/browse/planes.js';
  import { isKnownKind } from '#lib/activity/kinds.js';
  import type { Ev } from '#lib/activity/model.js';
  import { extractError } from '#lib/api-helpers.js';
  import AuditRowDetail from '#lib/components/audit/AuditRowDetail.svelte';
  import DiffPanel, { type DiffDetail } from '#lib/components/browse/DiffPanel.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import { m } from '#lib/paraglide/messages.js';

  interface Props {
    plane: BrowsePlane;
    request: Ev;
    apps: Map<string, { name?: string }>;
    workspaceId: string | undefined;
  }

  let { plane, request, apps, workspaceId }: Props = $props();

  let row = $state.raw<AuditLogRow | null>(null);
  let problem = $state('');
  let diff = $state<DiffDetail | null>(null);

  // Only the latest request opened writes.
  let loadGen = 0;
  async function load(id: string, kind: string) {
    const gen = ++loadGen;
    row = null;
    // A newer gateway's kind: this build has no view of its detail.
    problem = isKnownKind(kind) ? '' : m.activity_detail_unknown();
    if (!isKnownKind(kind)) return;
    try {
      const { data, error } = await plane.listAudit(
        { kind, request_id: id, limit: 1 },
        workspaceId ? { workspace_id: workspaceId } : {},
      );
      if (gen !== loadGen) return;
      row = data?.items[0] ?? null;
      if (!row) problem = error ? extractError(error, m.activity_detail_err()) : m.activity_detail_gone();
    } catch (e: unknown) {
      if (gen === loadGen) problem = extractError(e, m.activity_detail_err());
    }
  }
  $effect(() => {
    const { id, kind } = request;
    untrack(() => void load(id, kind));
  });
</script>

{#if row}
  {#key row.request_id}
    <AuditRowDetail {row} {apps} ondiff={(d) => (diff = d)} besideSession />
  {/key}
{:else if problem}
  <p class="py-6 text-center text-sm text-(--text-secondary)" role="alert">{problem}</p>
{:else}
  <Skeleton variant="text" />
{/if}

<DiffPanel {diff} onclose={() => (diff = null)} />
