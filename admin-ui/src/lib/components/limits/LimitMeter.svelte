<script lang="ts">
  // One limit against its cap: "12 of 20 · 60%" plus a bar. The status is
  // carried by text as well as colour (a reached limit says so in words), and
  // a limit with no cap shows only what was used. A `used` of null is use the
  // viewer may not see (other people's spend): the cap alone is shown.
  import Meter from '#lib/components/Meter.svelte';
  import { formatPercent } from '#lib/formatters.js';
  import { m } from '#lib/paraglide/messages.js';
  import { meterRatio, meterTone } from '#lib/limits.js';

  interface Props {
    label: string;
    used: number | null | undefined;
    cap: number | null | undefined;
    /** Renders a quantity (money, a count). */
    fmt: (n: number) => string;
    /** Where this cap comes from, when it is not the layer's own. */
    note?: string;
    /** Said instead of "limit reached" when reaching it refuses nothing at once. */
    reachedNote?: string;
    /** The percent of the cap it warns from: a budget's is its organisation's. */
    warnFrom?: number;
  }

  let { label, used, cap, fmt, note, reachedNote, warnFrom }: Props = $props();

  const ratio = $derived(used == null ? null : meterRatio(used, cap));
  const tone = $derived(meterTone(ratio, warnFrom));
  const TONE_VAR = { ok: 'var(--success)', warning: 'var(--warning)', error: 'var(--error)' } as const;
</script>

<div class="space-y-1 min-w-0">
  <div class="flex items-baseline justify-between gap-2 text-xs">
    <span class="text-(--text-secondary) min-w-0">
      {label}{#if note}<span class="text-xs">{' · '}{note}</span>{/if}
    </span>
    <span class="tabular-nums text-(--text-primary) whitespace-nowrap">
      {#if used == null}
        {#if cap != null && cap > 0}{m.limits_cap_use_hidden({ cap: fmt(cap) })}{/if}
      {:else if cap != null && cap > 0}
        {m.limits_used_of({ used: fmt(used), cap: fmt(cap) })}
        {#if ratio != null}<span class="text-(--text-secondary)">{' · '}{formatPercent(Math.round(ratio * 100), 0)}</span>{/if}
      {:else}
        {fmt(used)} · {m.limits_state_unlimited()}
      {/if}
    </span>
  </div>
  {#if ratio != null}
    <Meter percent={ratio * 100} color={TONE_VAR[tone]} />
    {#if tone === 'error'}<p class="text-xs font-medium {reachedNote ? 'text-(--text-secondary)' : 'text-(--error-text)'}">{reachedNote ?? m.limits_reached()}</p>{/if}
  {/if}
</div>
