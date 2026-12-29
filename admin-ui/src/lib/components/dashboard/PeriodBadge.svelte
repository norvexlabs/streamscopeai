<script lang="ts">
  // The small `Nd` / period mark of a card and of a panel's header. The header's
  // selector names the period once, so a figure that covers it carries no mark:
  // only another period (`now`, `<7d`) is written.

  import { m } from '#lib/paraglide/messages.js';
  import { consoleScope } from '#lib/scope.svelte.js';

  interface Props {
    /** Numeric day count (rendered as `${period}d`) or pre-formatted string. */
    period: number | string;
  }

  let { period }: Props = $props();

  const text = $derived(typeof period === 'number' ? m.period_days({ days: period }) : period);
  // A caller's text is this same message, or another period's.
  const same = $derived(text === m.period_days({ days: consoleScope.periodDays })); // i18n-ok: one message compared with itself
</script>

{#if text && !same}<span class="text-[11px] text-(--text-tertiary) tabular-nums">{text}</span>{/if}
