<script lang="ts">
  /** One check of a guardrail profile: what it reads, what it does, and the
   *  Default's lock on it. */
  import { page } from '$app/state';
  import { thref } from '#lib/tenant.js';
  import { canLock, cellView, checkWords, detectorChoice, flaggedFrom, FOLLOW, stepsOf, type Cell, type CheckView, type DetectorName, type Follow, type Mode, type OnError, type Saved } from '#lib/guardrailPolicy.js';
  import Icon from '#lib/components/Icon.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';

  interface Props {
    saved: Saved;
    check: CheckView;
    cell: Cell;
    /** The check is on and looks for none of the types the profile chose. */
    findsNone: boolean;
    /** The Default profile's id, for the link of a locked row. */
    defaultId: string | null;
    /** The tenant's detectors, where the check asks one of them. */
    detectors?: DetectorName[];
    /** The table's columns, as a grid class. */
    columns: string;
    onchange: (cell: Cell) => void;
  }

  let { saved, check, cell, findsNone, defaultId, detectors, columns, onchange }: Props = $props();

  const slug = $derived(page.params.slug ?? '');
  const words = $derived(checkWords(check));
  const view = $derived(cellView(saved, check, cell));
  const lockable = $derived(canLock(check, cell));
  const detector = $derived(detectors ? detectorChoice(saved, check, cell, detectors) : null);
</script>

{#snippet caption(text: string)}
  <span class="md:hidden block text-[10px] text-(--text-secondary) uppercase tracking-wider mb-1">{text}</span>
{/snippet}

<div class={['grid gap-3 md:gap-4 px-5 py-4 border-t', columns]} data-testid={`check-${check.kind}-${check.check}`}>
  <div class="min-w-0">
    <p class="text-sm font-medium text-(--text-primary)">{words.label}</p>
    {#if words.help}<p class="text-xs text-(--text-secondary) mt-0.5">{words.help}</p>{/if}
    {#if view.held}
      <p class="text-xs text-(--text-secondary) mt-1.5 flex items-start gap-1.5" data-testid="check-held">
        <span class="shrink-0 mt-0.5"><Icon name="lock" size="xs" /></span>
        <span>
          Locked by the Default profile. Only the same setting or a stricter one is possible.
          {#if defaultId}<a href={thref(slug, `/guardrail/profiles/${defaultId}`)} class="text-(--accent) hover:underline">Open the Default →</a>{/if}
        </span>
      </p>
    {/if}
    {#if view.note}<p class="text-xs text-(--warning) mt-1" data-testid="check-note">{view.note}</p>{/if}
    {#if findsNone}<p class="text-xs text-(--warning) mt-1" role="status" data-testid="check-finds-none">None of the selected types is checked here.</p>{/if}
  </div>

  <div class="min-w-0">
    {@render caption('Mode')}
    <SelectInput
      aria-label={`${words.label}: mode`}
      bind:value={() => view.mode, (v: Mode | Follow) => onchange({ ...cell, mode: v === FOLLOW ? null : v })}
    >
      {#each view.modes as o (o.value)}<option value={o.value}>{o.label}</option>{/each}
    </SelectInput>
    {#if detector}
      <div class="mt-2" data-testid="check-detector">
        <span class="block text-xs text-(--text-secondary) mb-1">Detector</span>
        {#if detector.held}
          <p class="text-sm text-(--text-primary)">{detector.held}</p>
          {#if detector.overridden}
            <p class="text-xs text-(--text-secondary) mt-1" data-testid="check-detector-overridden">
              This profile chose {detector.overridden}. The lock replaces this choice. While it is saved here, that detector cannot be deleted.
              <button type="button" class="text-(--accent) hover:underline disabled:opacity-50" onclick={() => onchange({ ...cell, steps: null })}>Remove this choice</button>
            </p>
          {/if}
        {:else}
          <SelectInput
            aria-label={`${words.label}: detector`}
            bind:value={() => detector.value, (v: string) => onchange({ ...cell, steps: stepsOf(v, cell, detectors ?? []) })}
          >
            {#each detector.options as o (o.value)}<option value={o.value}>{o.label}</option>{/each}
          </SelectInput>
          {#if detector.flagFrom !== undefined}
            <label class="block text-xs text-(--text-secondary) mt-2" data-testid="check-flag-from">
              Counts from (probability, 0 to 1)
              <NumberInput
                min={0}
                max={1}
                step={0.05}
                bind:value={() => detector.flagFrom ?? undefined, (v: number | null | undefined) => onchange({ ...cell, steps: flaggedFrom(cell, v ?? null) })}
              />
            </label>
          {/if}
        {/if}
      </div>
    {/if}
  </div>

  <div class="min-w-0">
    {@render caption('When the check fails')}
    {#if view.onErrors.length === 0 || view.runs.mode === 'off'}
      <span class="text-sm text-(--text-secondary)">–</span>
    {:else}
      <SelectInput
        aria-label={`${words.label}: when the check fails`}
        bind:value={() => view.onError, (v: OnError | Follow) => onchange({ ...cell, on_error: v === FOLLOW ? null : v })}
      >
        {#each view.onErrors as o (o.value)}<option value={o.value}>{o.label}</option>{/each}
      </SelectInput>
      {#if view.runs.mode === 'observe'}<p class="text-xs text-(--text-secondary) mt-1">Used in Enforce only.</p>{/if}
    {/if}
  </div>

  <div class="min-w-0">
    {@render caption('What Enforce does')}
    <p class="text-xs text-(--text-secondary)">{words.enforce}</p>
  </div>

  {#if saved.place === 'default'}
    <div class="min-w-0" data-testid="check-lock">
      <ToggleSetting
        label="Lock"
        description={!lockable ? 'Turn the check on first.' : cell.locked ? 'Unlock it to turn the check Off.' : undefined}
        disabled={!lockable}
        bind:value={() => cell.locked, (v) => onchange({ ...cell, locked: v })}
      />
    </div>
  {/if}
</div>
