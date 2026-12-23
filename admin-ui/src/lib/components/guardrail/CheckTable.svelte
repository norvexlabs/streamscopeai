<script lang="ts">
  /** The checks of one kind, or of one question, in the server's order: a table, or one block for
   *  each check on a narrow screen. */
  import { checkKey, looksForNoneOf, type Cell, type DetectorName, type Draft, type Saved } from '#lib/guardrailPolicy.js';
  import CheckRow from '#lib/components/guardrail/CheckRow.svelte';

  interface Props {
    kind: string;
    saved: Saved;
    draft: Draft;
    defaultId: string | null;
    /** The tenant's detectors; absent where a check asks none, or when they are not known. */
    detectors?: DetectorName[];
    onchange: (key: string, cell: Cell) => void;
  }

  let { kind, saved, draft, defaultId, detectors, onchange }: Props = $props();

  const isDefault = $derived(saved.place === 'default');
  const rows = $derived(saved.policy.checks.filter((c) => c.kind === kind));
  const columns = $derived(isDefault ? 'md:grid-cols-5' : 'md:grid-cols-4');
</script>

<div class="card overflow-hidden">
  {#if isDefault}
    <p class="px-5 py-3 text-xs text-(--text-secondary)">
      Lock a check to apply it to every workspace, except the Agent workspace. Another profile can then only use the same setting or a stricter one.
    </p>
  {/if}
  <div class={['hidden md:grid gap-4 px-5 py-2 text-[10px] text-(--text-secondary) uppercase tracking-wider', columns, { 'border-t': isDefault }]}>
    <span>Check</span>
    <span>Mode</span>
    <span>When the check fails</span>
    <span>What Enforce does</span>
    {#if isDefault}<span>Lock</span>{/if}
  </div>
  {#each rows as check (checkKey(check))}
    {const key = $derived(checkKey(check))}
    <CheckRow {saved} {check} cell={draft.checks[key]} findsNone={looksForNoneOf(saved, draft, check)} {defaultId} {detectors} {columns} onchange={(cell) => onchange(key, cell)} />
  {/each}
</div>
