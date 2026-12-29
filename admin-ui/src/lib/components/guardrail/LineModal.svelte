<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  /** What one detector does with one text of a profile. Its values go to the
   *  profile's draft with Done; the profile's own Save stores them. */
  import {
    checkKey, checkLabel, detectorName, FOLLOW, kindOf, lineView, piiProblem,
    takesSpotlight, whyFindsNothing, type Cell, type CheckView, type Draft, type Follow, type Level, type Mode, type OnError,
    type PiiDraft, type Saved,
  } from '#lib/guardrailPolicy.js';
  import { page } from '$app/state';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { thref } from '#lib/tenant.js';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import PiiSettings from './PiiSettings.svelte';

  /** Mounted while it is open: it starts from the draft each time. */
  interface Props {
    saved: Saved;
    draft: Draft;
    view: CheckView;
    /** The Default profile's id, for the link of a locked line. */
    defaultId: string | null;
    readOnly: boolean;
    /** Why the line can be taken off here; absent where it cannot. */
    onremove?: () => void;
    onclose: () => void;
    ondone: (cell: Cell, pii: PiiDraft) => void;
  }
  let { saved, draft, view, defaultId, readOnly, onremove, onclose, ondone }: Props = $props();

  const form = useDirtyForm();
  const uid = $props.id();
  // svelte-ignore state_referenced_locally
  let cell = $state<Cell>($state.snapshot(draft.checks[checkKey(view)]));
  // svelte-ignore state_referenced_locally
  let pii = $state<PiiDraft>($state.snapshot(draft.pii));

  const slug = $derived(page.params.slug ?? '');
  const kind = $derived(kindOf(view));
  const line = $derived(lineView(saved, view, cell));
  const problem = $derived(kind === 'pii' ? piiProblem(pii) : null);
  const findsNothing = $derived(kind === 'pii' ? whyFindsNothing(saved, { ...draft, pii, checks: { ...draft.checks, [checkKey(view)]: cell } }, view) : null);

  function set(change: Partial<Cell>) {
    cell = { ...cell, ...change };
    form.markDirty();
  }
  const own = <T extends string>(value: T | Follow): T | null => (value === FOLLOW ? null : value);

  function setMode(value: Mode | Follow) {
    const mode = own(value);
    set({ mode });
  }

  function done() {
    form.markClean();
    ondone($state.snapshot(cell), $state.snapshot(pii));
  }
</script>

{#snippet yesOrNo(field: 'notify' | 'spotlight', label: string, description: string)}
  {#if line.follow}
    <FormField {label} for={`${uid}-${field}`} help={description}>
      <SelectInput
        id={`${uid}-${field}`}
        bind:value={() => (cell[field] === null ? FOLLOW : cell[field] ? 'on' : 'off'), (v: string) => set({ [field]: v === FOLLOW ? null : v === 'on' })}
      >
        <option value={FOLLOW}>{line.follow[field]}</option>
        <option value="off">{m.common_off()}</option>
        <option value="on">{m.common_on()}</option>
      </SelectInput>
    </FormField>
  {:else}
    <ToggleSetting {label} {description} bind:value={() => line.runs[field], (v) => set({ [field]: v })} />
  {/if}
{/snippet}

<FormModal
  open
  title={m.guardrail_line_title({ detector: detectorName(view), text: checkLabel(view.check) })}
  maxWidth="max-w-xl"
  {form}
  {readOnly}
  saveLabel={m.common_done()}
  saveDisabled={problem !== null}
  saveDisabledHint={problem ?? ''}
  {onclose}
  onsave={done}
>
  {#if line.held}
    <FormError severity="info" message={m.guardrail_line_locked()} />
    {#if defaultId}
      <p class="text-xs"><a href={thref(slug, `/guardrail/profiles/${defaultId}`)} class="text-(--accent) hover:underline">{m.guardrail_open_default()}</a></p>
    {/if}
  {/if}
  {#if line.note}<p class="text-xs text-(--warning-text)" data-testid="line-note">{line.note}</p>{/if}

  <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
    <FormField label={m.common_mode()} for={`${uid}-mode`}>
      <SelectInput id={`${uid}-mode`} bind:value={() => line.mode, setMode}>
        {#each line.modes as o (o.value)}<option value={o.value}>{o.label}</option>{/each}
      </SelectInput>
    </FormField>
    <FormField label={m.guardrail_level()} for={`${uid}-level`}>
      <SelectInput id={`${uid}-level`} bind:value={() => line.level, (v: Level | Follow) => set({ level: own(v) })}>
        {#each line.levels as o (o.value)}<option value={o.value}>{o.label}</option>{/each}
      </SelectInput>
    </FormField>
  </div>
  <p class="text-xs text-(--text-secondary)">{line.about} {m.guardrail_level_help()}</p>

  {#if line.onErrors.length > 0}
    <FormField label={m.guardrail_no_answer()} for={`${uid}-error`} help={m.guardrail_no_answer_help()}>
      <SelectInput id={`${uid}-error`} bind:value={() => line.onError, (v: OnError | Follow) => set({ on_error: own(v) })}>
        {#each line.onErrors as o (o.value)}<option value={o.value}>{o.label}</option>{/each}
      </SelectInput>
    </FormField>
  {/if}

  {@render yesOrNo('notify', m.guardrail_notify(), m.guardrail_notify_help())}
  {#if takesSpotlight(view)}
    {@render yesOrNo('spotlight', m.guardrail_spotlight(), m.guardrail_spotlight_help())}
  {/if}
  {#if saved.place === 'default'}
    <ToggleSetting
      label={m.guardrail_lock()}
      description={line.runs.mode === 'off' ? m.guardrail_lock_needs_mode() : m.guardrail_lock_help()}
      disabled={line.runs.mode === 'off'}
      bind:value={() => cell.locked, (locked) => set({ locked })}
    />
  {/if}

  {#if kind === 'pii'}
    <div class="border-t border-(--border) pt-4">
      <h4 class="text-sm font-semibold text-(--text-primary) mb-3">{m.guardrail_every_text()}</h4>
      <PiiSettings policy={saved.policy} layered={saved.place === 'layered'} value={pii} {findsNothing} {problem} onchange={(next) => { pii = next; form.markDirty(); }} />
    </div>
  {/if}

  {#if onremove}
    <button type="button" onclick={onremove} class="text-xs text-(--error) hover:underline" data-testid="line-remove">{m.guardrail_remove_from({ text: checkLabel(view.check) })}</button>
  {/if}
</FormModal>
