<script lang="ts">
  // One request's detail, whatever its kind: what an audit row opens into, and
  // what the activity explorer shows beside its list.
  import type { AuditLogRow } from '#lib/api-types.js';
  import A2aAuditDetail from '#lib/components/A2aAuditDetail.svelte';
  import LlmAuditDetail from '#lib/components/LlmAuditDetail.svelte';
  import McpAuditDetail from '#lib/components/McpAuditDetail.svelte';
  import WebAuditDetail from '#lib/components/WebAuditDetail.svelte';
  import { page } from '$app/state';
  import { consolePlane, portalPlane } from '#lib/browse/planes.js';
  import DetectorScores from '#lib/components/guardrail/DetectorScores.svelte';
  import { extractError } from '#lib/api-helpers.js';
  import FindingsList from '#lib/components/findings/FindingsList.svelte';
  import type { Finding } from '#lib/findings.js';
  import { m } from '#lib/paraglide/messages.js';
  import { pageHidden } from '#lib/portalPages.svelte.js';
  import { pointAt, SPOTS, spotOf } from '#lib/pointAt.js';
  import { isSelfScoped, portalWorkspace } from '#lib/selfScoped.js';
  import type { DiffDetail } from '#lib/components/browse/DiffPanel.svelte';

  interface Props {
    row: AuditLogRow;
    apps: Map<string, { name?: string }>;
    qosClassNames?: Map<string, string>;
    ondiff: (d: DiffDetail) => void;
    /** Filter the list by the row's user; absent where no list does. */
    onfilteruser?: (email: string) => void;
    /** Shown beside its session's conversation: see `LlmAuditDetail`. */
    besideSession?: boolean;
  }

  let { row, apps, qosClassNames, ondiff, onfilteruser, besideSession }: Props = $props();

  const selfScoped = isSelfScoped();
  const viewedWorkspace = portalWorkspace();
  const plane = selfScoped ? portalPlane : consolePlane;

  /** With the Sessions page hidden, what was found is not theirs to read: the
   *  chips of the row say it instead. */
  const listed = $derived(!!row.finding && !pageHidden('sessions', page.data));
  const head = $derived(row.finding && !listed ? undefined : found);

  let findings = $state<Finding[]>([]);
  let more = $state(false);
  /** Why they could not be read. */
  let failed = $state('');

  async function load(request: string) {
    const read = await plane.findings({ request }, viewedWorkspace()).catch((error: unknown) => ({ data: undefined, error }));
    if (request !== row.request_id) return;
    failed = read.data ? '' : extractError(read.error, m.common_load_failed());
    // The row says when.
    findings = (read.data?.items ?? []).map((f) => ({ ...f, at: null }));
    more = read.data?.has_more ?? false;
  }
  $effect(() => {
    if (listed) void load(row.request_id);
  });

  let box = $state<HTMLElement>();

  /** To the call or the text below that it was found in; to the head of the
   *  request's content when that one is not known. */
  function goTo(f: Finding): boolean {
    const spots = [...(box?.parentElement?.querySelectorAll<HTMLElement>(SPOTS) ?? [])];
    return pointAt(spotOf(spots, f) ?? (box?.nextElementSibling as HTMLElement | null));
  }
</script>

<!-- What the detectors said of it: the head of the request's own
     content, wherever its kind shows that. -->
{#snippet found()}
  <div class="mb-3 empty:hidden" bind:this={box}>
    {#if listed && (failed || findings.length > 0)}
      <FindingsList {findings} {failed} onretry={() => void load(row.request_id)} {more} ongo={row.kind === 'llm' ? goTo : undefined} footer={selfScoped ? undefined : scores} />
    {:else if !selfScoped}
      <DetectorScores {row} />
    {/if}
  </div>
{/snippet}
{#snippet scores()}<DetectorScores {row} within />{/snippet}

{#if row.kind === 'mcp'}
  <McpAuditDetail {row} {onfilteruser} found={head} />
{:else if row.kind === 'a2a'}
  <A2aAuditDetail {row} {onfilteruser} {besideSession} found={head} />
{:else if row.kind === 'web'}
  <WebAuditDetail {row} {onfilteruser} found={head} />
{:else}
  <LlmAuditDetail {row} appRegistry={apps} {qosClassNames} {ondiff} {besideSession} found={head} />
{/if}
