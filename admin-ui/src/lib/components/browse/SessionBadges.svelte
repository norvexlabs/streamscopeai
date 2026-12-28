<script lang="ts">
  // The attention badges of a session, or of a run's sessions: a few chips,
  // then a count whose tooltip names the others.
  import { BADGE_REGISTRY, isAttentionCode, isFilterable, type BadgeCode } from '#lib/badges.js';

  interface Props {
    codes: readonly BadgeCode[];
    /** A chip was clicked: filter the list by it. Without it they only show, as
     *  one that the badge filter does not offer always does. */
    onbadge?: (code: BadgeCode) => void;
    /** The codes the list is filtered on: shown too, attention codes or not,
     *  so the row says why it matched. */
    filtered?: readonly string[];
  }

  let { codes, onbadge, filtered = [] }: Props = $props();

  const CHIPS = 3;
  const shown = $derived(codes.filter((c) => isAttentionCode(c) || filtered.includes(c)));
  const more = $derived(shown.slice(CHIPS));
</script>

{#each shown.slice(0, CHIPS) as code (code)}
  {const entry = $derived(BADGE_REGISTRY[code])}
  {#if onbadge && isFilterable(code)}
    <button type="button" title={entry.help()} onclick={() => onbadge(code)} class="relative z-10 rounded-sm px-1.5 py-0.5 text-[10px] {entry.classes}">{entry.label}</button>
  {:else}
    <span title={entry.help()} class="rounded-sm px-1.5 py-0.5 text-[10px] {entry.classes}">{entry.label}</span>
  {/if}
{/each}
{#if more.length > 0}
  <span title={more.map((c) => BADGE_REGISTRY[c].label).join(', ')} class="rounded-sm bg-(--tag-neutral-bg) px-1.5 py-0.5 text-[10px] text-(--tag-neutral-text)">+{more.length}</span>
{/if}
