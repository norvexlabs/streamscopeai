<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  /** One text of a profile, and the detectors that read it: a button for each. */
  import { whyNotReading, type Detector } from '#lib/guardrailDetectors.js';
  import {
    CHECK_INFO, checkKey, detectorId, detectorName, LEVEL_NAME, linesOf, lineView, MODE_NAME, owns, whyFindsNothing,
    type Checkpoint, type CheckView, type Draft, type Saved,
  } from '#lib/guardrailPolicy.js';
  import Icon from '#lib/components/Icon.svelte';

  interface Props {
    text: Checkpoint;
    saved: Saved;
    draft: Draft;
    detectors: Detector[];
    readOnly: boolean;
    saving: boolean;
    onopen: (view: CheckView) => void;
    onadd: () => void;
  }
  let { text, saved, draft, detectors, readOnly, saving, onopen, onadd }: Props = $props();

  const info = $derived(CHECK_INFO[text]);
  const lines = $derived(
    linesOf(saved, draft, text).map((view) => {
      const cell = draft.checks[checkKey(view)];
      const line = lineView(saved, view, cell);
      const detector = detectors.find((d) => d.id === detectorId(view));
      const on = line.runs.mode !== 'off';
      // What the Default locks here is its own, on its own page.
      const locked = line.held || cell.locked;
      const problem = on ? ((detector && whyNotReading(detector)) ?? whyFindsNothing(saved, draft, view)) : null;
      return { view, line, locked, on, followed: line.follow !== null && !owns(cell), problem };
    }),
  );
  const TONE = { off: 'bg-(--bg-elevated) text-(--text-secondary)', observe: 'bg-(--accent)/15 text-(--accent)', enforce: 'bg-(--warning-bg) text-(--warning-text)' } as const;
</script>

<div class="grid gap-2 md:grid-cols-[16rem_1fr] md:gap-5 px-5 py-4" data-testid={`text-${text}`}>
  <div class="min-w-0">
    <h3 class="text-sm font-medium text-(--text-primary)">{info.label}</h3>
    <p class="text-xs text-(--text-secondary) mt-0.5">{info.help}</p>
  </div>
  <div class="min-w-0">
    <div class="flex flex-wrap items-center gap-2">
      {#each lines as { view, line, locked, on, followed } (view.kind)}
        <button
          type="button"
          onclick={() => onopen(view)}
          disabled={saving}
          data-testid="line"
          class="inline-flex flex-wrap items-center gap-x-2 gap-y-1 px-2.5 py-1.5 rounded-lg border text-sm text-left text-(--text-primary) enabled:hover:border-(--accent) transition-colors
            {followed ? 'border-dashed border-(--border)' : 'border-(--border) bg-(--bg-elevated)'}"
        >
          {#if locked}<span class="text-(--text-secondary)" title={m.guardrail_locked_by_default()}><Icon name="lock" size="xs" /><span class="sr-only">{m.guardrail_locked()}</span></span>{/if}
          <span class="wrap-anywhere">{detectorName(view)}</span>
          <span class="px-1.5 py-0.5 rounded-sm text-[11px] font-medium {TONE[line.runs.mode]}">{MODE_NAME[line.runs.mode]}</span>
          {#if on}<span class="text-xs text-(--text-secondary)">{line.runs.notify ? m.guardrail_level_notify({ level: LEVEL_NAME[line.runs.level] }) : LEVEL_NAME[line.runs.level]}</span>{/if}
          {#if followed}<span class="text-xs text-(--text-secondary)">{m.guardrail_from_default()}</span>{/if}
        </button>
      {:else}
        <span class="text-sm text-(--text-secondary)">{m.guardrail_not_checked()}</span>
      {/each}
      {#if !readOnly}
        <button
          type="button"
          onclick={onadd}
          disabled={saving}
          aria-label={m.guardrail_add_to({ text: info.label })}
          class="px-2.5 py-1.5 rounded-lg border border-dashed border-(--border) text-sm text-(--accent) hover:border-(--accent) transition-colors"
        >{m.guardrail_add()}</button>
      {/if}
    </div>
    {#each lines.filter((l) => l.problem) as { view, problem } (view.kind)}
      <p class="text-xs text-(--warning-text) mt-2" role="status" data-testid="line-problem">{m.guardrail_line_problem({ detector: detectorName(view), problem: problem ?? '' })}</p>
    {/each}
  </div>
</div>
