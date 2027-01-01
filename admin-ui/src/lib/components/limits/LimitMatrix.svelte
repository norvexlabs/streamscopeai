<script lang="ts">
  // What limits one member, in a narrow column: a line per limit, a column per
  // bucket that applies, widest first. The same stack as <EffectiveLimitStack>,
  // and the same words: where a bucket's caps come from, which one is closest to
  // its cap, what only alerts.
  import { m } from '#lib/paraglide/messages.js';
  import type { components } from '#lib/generated/api-types.js';
  import { formatAmount, formatNumber, formatPercent, formatTokens } from '#lib/formatters.js';
  import { inheritedNote, limitBucketLabel, limitSourceLabel, meterRatio, meterTone } from '#lib/limits.js';
  import Meter from '#lib/components/Meter.svelte';

  type Stack = components['schemas']['EffectiveLimitStack'];
  let { stack }: { stack: Stack } = $props();

  const money = (n: number) => formatAmount(n, stack.currency);
  const TONE = { ok: 'var(--success)', warning: 'var(--warning)', error: 'var(--error)' } as const;
  // `rate`: an LLM rate, which spare capacity may pass; budgets, MCP and A2A refuse.
  const ROWS = [
    { label: m.limits_daily_short, key: 'daily_budget', fmt: money, rate: false, budget: true },
    { label: m.limits_monthly_short, key: 'monthly_budget', fmt: money, rate: false, budget: true },
    { label: m.limits_rpm_short, key: 'requests_per_minute', fmt: formatNumber, rate: true, budget: false },
    { label: m.limits_rpm_mcp_short, key: 'requests_per_minute_mcp', fmt: formatNumber, rate: false, budget: false },
    { label: m.limits_rpm_a2a_short, key: 'requests_per_minute_a2a', fmt: formatNumber, rate: false, budget: false },
    { label: m.limits_tpm_short, key: 'tokens_per_minute', fmt: formatTokens, rate: true, budget: false },
  ] as const;
  const rows = $derived(ROWS.filter((r) => stack.layers.some((l) => l[r.key].cap != null)));
</script>

{#if stack.layers.length === 0 || rows.length === 0}
  <p class="text-sm text-(--text-secondary)">{m.limits_none()}</p>
{:else}
  <div class="overflow-x-auto">
    <table class="w-full text-xs">
      <thead>
        <tr class="text-left align-bottom">
          <td></td>
          {#each stack.layers as l (l.bucket + (l.key_id ?? ''))}
            <th scope="col" class="pb-1.5 pl-3 font-normal text-[11px] leading-4 text-(--text-tertiary)">
              <span class="block font-medium text-(--text-primary)">{limitBucketLabel(l.bucket, l.key_name, l.key_prefix)}</span>
              {limitSourceLabel(l.source)}
              {#if l.budget_mode === 'alert_only'}<span class="block text-(--warning-text)">{m.limits_alert_only()}</span>{/if}
              {#if l.binding}<span class="block font-medium text-(--warning-text)">{m.limits_binding()}</span>{/if}
            </th>
          {/each}
        </tr>
      </thead>
      <tbody>
        {#each rows as r (r.key)}
          <tr class="border-t border-(--border) align-top">
            <th scope="row" class="py-2 text-left font-normal text-(--text-secondary)">{r.label()}</th>
            {#each stack.layers as l (l.bucket + (l.key_id ?? ''))}
              {const meter = $derived(l[r.key])}
              {const ratio = $derived(meter.used == null ? null : meterRatio(meter.used, meter.cap))}
              <td class="py-2 pl-3 min-w-20 tabular-nums">
                {#if meter.cap == null}
                  <span class="text-(--text-tertiary)">--</span>
                {:else if meter.used == null}
                  <span class="text-(--text-primary)">{m.limits_cap_use_hidden({ cap: r.fmt(meter.cap) })}</span>
                {:else}
                  <p class="text-(--text-primary)">{r.fmt(meter.used)}<span class="text-(--text-tertiary)"> / {r.fmt(meter.cap)}</span></p>
                  {#if ratio != null}
                    <div class="mt-0.5 flex items-center gap-2">
                      <div class="flex-1"><Meter percent={ratio * 100} color={TONE[meterTone(ratio, r.budget ? stack.budget_alert_percent : undefined)]} /></div>
                      <span class="w-8 shrink-0 text-right text-[11px] text-(--text-secondary)">{formatPercent(Math.round(ratio * 100), 0)}</span>
                    </div>
                    {#if ratio >= 1}
                      {const spare = $derived(r.rate && stack.uses_spare_capacity)}
                      <p class="mt-0.5 text-xs font-medium {spare ? 'text-(--text-secondary)' : 'text-(--error-text)'}">{spare ? m.limits_reached_spare() : m.limits_reached()}</p>
                    {/if}
                  {/if}
                {/if}
                {#if meter.cap != null && inheritedNote(l, meter)}<p class="mt-0.5 text-xs text-(--text-tertiary)">{inheritedNote(l, meter)}</p>{/if}
              </td>
            {/each}
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}
