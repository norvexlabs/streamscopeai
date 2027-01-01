<script lang="ts">
  // One request read beside its list, which keeps its filters, its page and its
  // place. The same line and the same detail as the request's own page
  // (`RequestView`), whose link stands in the head: what is open here is not in
  // the address. The list around it says which workspace is viewed (portal).
  import { untrack } from 'svelte';
  import { Dialog } from 'bits-ui';
  import type { AuditLogRow } from '#lib/api-types.js';
  import type { AuditOptions, BrowsePlane } from '#lib/browse/planes.js';
  import { useOneRequest } from '#lib/browse/oneRequest.svelte.js';
  import AuditRowCard from '#lib/components/audit/AuditRowCard.svelte';
  import AuditRowDetail from '#lib/components/audit/AuditRowDetail.svelte';
  import DiffPanel, { type DiffDetail } from '#lib/components/browse/DiffPanel.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import { m } from '#lib/paraglide/messages.js';

  interface Props {
    plane: BrowsePlane;
    /** The requests listed, in their order: what the arrows go through. */
    ids: readonly string[];
    /** The one read; `null` closes the panel. */
    id: string | null;
    options: Pick<AuditOptions, 'apps' | 'qosClassNames'>;
    workspaceId?: string;
    /** The request's own page. */
    hrefOf: (id: string) => string;
    /** The activity around a request; absent where no row links to it. */
    exploreOf?: (row: AuditLogRow) => string | null;
    onfilteruser?: (email: string) => void;
  }
  let { plane, ids, id = $bindable(), options, workspaceId, hrefOf, exploreOf, onfilteruser }: Props = $props();

  // svelte-ignore state_referenced_locally
  const request = useOneRequest(plane);
  let diff = $state<DiffDetail | null>(null);
  let content = $state<HTMLElement | null>(null);
  $effect(() => {
    const wanted = id;
    // A comparison belongs to the request it was opened from.
    diff = null;
    if (wanted) untrack(() => void request.read(wanted, 'all', workspaceId));
  });

  const at = $derived(id ? ids.indexOf(id) : -1);
  function step(by: number) {
    const next = at < 0 ? undefined : ids[at + by];
    if (!next) return;
    id = next;
  }
  function onkeydown(e: KeyboardEvent) {
    // The keys are the comparison's while it is open.
    if (diff || e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.target instanceof HTMLElement && e.target.closest('input, textarea, select, [role=listbox], [role=tablist]')) return;
    const by = { ArrowDown: 1, j: 1, ArrowUp: -1, k: -1 }[e.key];
    if (!by) return;
    e.preventDefault();
    step(by);
  }
  // Escape closes what is on top: the comparison first.
  function onEscapeKeydown(e: KeyboardEvent) {
    if (!diff) return;
    e.preventDefault();
    diff = null;
  }
  const ofUser = $derived(onfilteruser && ((email: string) => { id = null; onfilteruser(email); }));

  const BUTTON = 'inline-flex h-7 min-w-7 items-center justify-center rounded-md border border-(--border) px-2 text-xs text-(--text-secondary) hover:text-(--text-primary) aria-disabled:opacity-40';
</script>

<Dialog.Root bind:open={() => id !== null, (open) => { if (!open) id = null; }}>
  <Dialog.Portal>
    <Dialog.Overlay class="fixed inset-0 z-40 bg-(--bg-scrim)" />
    <Dialog.Content
      {onkeydown}
      {onEscapeKeydown}
      bind:ref={content}
      onOpenAutoFocus={(e) => { e.preventDefault(); content?.focus(); }}
      tabindex={-1}
      aria-modal="true"
      data-testid="request-panel"
      class="fixed inset-y-0 right-0 z-50 flex w-[min(60rem,100vw)] flex-col border-l border-(--border) bg-(--bg-primary) shadow-(--shadow-pop) outline-none">
      <div class="flex h-12 shrink-0 items-center gap-2 border-b border-(--border) px-4">
        <Dialog.Title class="text-sm font-semibold text-(--text-primary)">{m.browse_panel_title()}</Dialog.Title>
        {#if at >= 0}<span class="text-xs tabular-nums text-(--text-tertiary)">{m.browse_panel_place({ at: at + 1, count: ids.length })}</span>{/if}
        <!-- Not `disabled` at an end: the button would lose the focus, and the keys with it. -->
        <div class="ml-auto flex items-center gap-2" title={m.browse_panel_help()}>
          <button type="button" class={BUTTON} onclick={() => step(-1)} aria-disabled={at <= 0} aria-label={m.activity_previous()}><Icon name="chevronUp" size="sm" color="currentColor" /></button>
          <button type="button" class={BUTTON} onclick={() => step(1)} aria-disabled={at < 0 || at >= ids.length - 1} aria-label={m.activity_next()}><Icon name="chevronDown" size="sm" color="currentColor" /></button>
        </div>
        {#if id}<a class={BUTTON} href={hrefOf(id)}>{m.browse_panel_open()}</a>{/if}
        <Dialog.Close class={BUTTON} aria-label={m.common_close()}><Icon name="close" size="sm" color="currentColor" /></Dialog.Close>
      </div>
      <div class="flex-1 overflow-y-auto">
        {#if request.row}
          {const row = $derived(request.row)}
          {#key row.request_id}
            <AuditRowCard {row} explore={exploreOf?.(row)} onFilterUser={ofUser} />
            <div class="px-5 py-4">
              <AuditRowDetail {row} apps={options.apps} qosClassNames={options.qosClassNames} onfilteruser={ofUser} ondiff={(d) => (diff = d)} />
            </div>
          {/key}
        {:else if request.gone}
          <EmptyState title={m.audit_request_gone_title()} body={m.activity_detail_gone()} />
        {:else if request.problem}
          <div class="p-5"><ReadFailure title={m.activity_detail_err()} error={request.problem} onretry={() => id && void request.read(id, 'all', workspaceId)} /></div>
        {:else}
          <div class="p-5"><Skeleton variant="text" count={8} /></div>
        {/if}
      </div>
      <!-- Inside the dialog: outside of it, a click on the comparison would close both. -->
      <DiffPanel {diff} onclose={() => (diff = null)} />
    </Dialog.Content>
  </Dialog.Portal>
</Dialog.Root>
