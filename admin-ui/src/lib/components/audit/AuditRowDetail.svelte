<script lang="ts">
  // One request's detail, whatever its kind: what an audit row opens into, and
  // what the activity explorer shows beside its list.
  import type { AuditLogRow } from '#lib/api-types.js';
  import A2aAuditDetail from '#lib/components/A2aAuditDetail.svelte';
  import LlmAuditDetail from '#lib/components/LlmAuditDetail.svelte';
  import McpAuditDetail from '#lib/components/McpAuditDetail.svelte';
  import WebAuditDetail from '#lib/components/WebAuditDetail.svelte';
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
</script>

{#if row.kind === 'mcp'}
  <McpAuditDetail {row} {onfilteruser} />
{:else if row.kind === 'a2a'}
  <A2aAuditDetail {row} {onfilteruser} {besideSession} />
{:else if row.kind === 'web'}
  <WebAuditDetail {row} {onfilteruser} />
{:else}
  <LlmAuditDetail {row} appRegistry={apps} {qosClassNames} {ondiff} {besideSession} />
{/if}
