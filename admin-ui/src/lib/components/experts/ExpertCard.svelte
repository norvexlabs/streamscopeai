<script lang="ts">
  /**
   * One expert, described for someone deciding whether it should run: its
   * name, what it looks for, what it reads, the model it asks, and where it runs. Shared by the expert-profile membership editor
   * (`membership` set: the whole card toggles membership) and the Definitions
   * list (`control` and `actions` snippets: enable switch, edit, memory…).
   */
  import type { Snippet } from 'svelte';
  import type { AgentExpert } from '#lib/api-types.js';
  import type { CardState } from '#lib/expertMembership.js';
  import type { AskedLlm } from '#lib/expertModels.js';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import { inputTypeInfo, outputTypeInfo } from '#lib/colormaps/experts.js';
  import { expertName, flaggedAnswers, placeHref, placeLabel, placesOf, readsLabel } from '#lib/expertQuestions.js';
  import { levelWord } from '#lib/findings.js';
  import { page } from '$app/state';
  import { thref } from '#lib/tenant.js';
  import { formatCount, formatTimeAgo } from '#lib/formatters.js';

  interface Props {
    expert: AgentExpert;
    /** The LLM it asks, where it asks one. */
    llm: AskedLlm;
    /** Selection mode: how the expert stands on the profile. */
    membership?: CardState;
    /** Selection mode: called with whether the profile should list the expert. */
    onselect?: (listed: boolean) => void;
    /** Selection mode: the toggle is locked (e.g. while a save is in flight). */
    disabled?: boolean;
    /** Top-right control outside selection mode (e.g. the enable switch). */
    control?: Snippet;
    /** Footer row of actions outside selection mode. */
    actions?: Snippet;
  }

  let { expert, membership, onselect, disabled = false, control, actions, llm }: Props = $props();

  // In selection mode a label stretched over the card makes all of it toggle;
  // only the chips that carry a tooltip sit above it (`relative z-10`).
  const INHERITED_HINT = 'Runs here because the Default profile includes it. Remove it from the Default to stop it.';
  const ALSO_HINT = 'This profile lists it, and the Default includes it too: unticking removes this profile\'s own listing, and it keeps running here while the Default includes it.';

  const slug = $derived(page.params.slug ?? '');
  const selectable = $derived(membership !== undefined);
  const selected = $derived(membership?.runs ?? false);
  const inherited = $derived(membership?.locked ?? false);
  const inputId = $derived(`expert-select-${expert.id}`);
  const title = $derived(expertName(expert));
  const asks = $derived(expert.question);
  const inputs = $derived(
    asks
      ? asks.reads.map((r) => ({ color: 'teal' as const, label: readsLabel(r).toLowerCase(), hint: undefined }))
      : expert.input_types.map((t) => inputTypeInfo(t)),
  );
  // The server refuses to add it: it would read nothing.
  const noModel = $derived(asks !== null && !asks.asks && !selected);
  const places = $derived(placesOf(expert.used_by));
  const live = $derived(asks !== null && !asks.reads.includes('session'));
  // What a live expert read is counted on the dashboard, not here.
  const hasFooter = $derived(!live || !expert.enabled || expert.has_memory);
  const outputs = $derived(expert.output_types.map((t) => outputTypeInfo(t)));
  // In a profile, dimmed when it will not run there: deselected, or switched
  // off everywhere. The Definitions list keeps its controls at full strength.
  const muted = $derived(selectable && (!selected || !expert.enabled));
</script>

{#snippet body()}
  <div class="flex items-start gap-3">
    <span
      class="mt-1.5 w-2.5 h-2.5 rounded-full shrink-0 {expert.color ? '' : 'bg-(--text-secondary)'}"
      style={expert.color ? `background-color: ${expert.color}` : undefined}
    ></span>
    <div class="min-w-0 flex-1">
      <div class="flex items-center gap-2 flex-wrap">
        <h3 class="text-sm font-semibold text-(--text-primary)">{title}</h3>
        <TagBadge color={expert.is_builtin ? 'blue' : 'neutral'} class="text-[10px]">
          {expert.is_builtin ? 'Built-in' : 'Custom'}
        </TagBadge>
        {#if inherited}
          <TagBadge color="teal" class="relative z-10 text-[10px]" title={INHERITED_HINT}>From Default</TagBadge>
        {:else if membership?.inDefault}
          <TagBadge color="teal" class="relative z-10 text-[10px]" title={ALSO_HINT}>Also in Default</TagBadge>
        {/if}
      </div>
    </div>
    {#if selectable}
      <input
        id={inputId}
        type="checkbox"
        class="relative z-10 mt-1 w-4 h-4 shrink-0 accent-(--accent) cursor-pointer"
        checked={selected}
        disabled={inherited || disabled || noModel}
        title={inherited ? INHERITED_HINT : noModel ? 'It needs a model first. Choose one in Definitions.' : undefined}
        onchange={(e) => {
          const box = e.currentTarget as HTMLInputElement;
          onselect?.(box.checked);
          // Unticking an own listing the Default also holds leaves the expert
          // running, so `checked` stays true and a one-way binding would not
          // write the box back: set it to what now runs.
          box.checked = box.checked || (membership?.inDefault ?? false);
        }}
        aria-label="Run {title} in this profile"
      />
    {:else if control}
      <div class="shrink-0">{@render control()}</div>
    {/if}
  </div>

  {#if expert.description}
    <p class="text-sm text-(--text-secondary) leading-snug">{expert.description}</p>
  {/if}

  <dl class="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1.5 text-xs items-baseline">
    <dt class="text-(--text-secondary) uppercase tracking-wider text-[10px]">Reads</dt>
    <dd class="flex flex-wrap gap-1">
      {#each inputs as i, idx (idx)}
        <TagBadge color={i.color} title={i.hint} class="relative z-10 text-[10px]">{i.label}</TagBadge>
      {/each}
    </dd>
    {#if asks}
      <dt class="text-(--text-secondary) uppercase tracking-wider text-[10px]">Flags</dt>
      <dd class="text-(--text-primary) wrap-break-word">
        {#if asks.answer}“{flaggedAnswers(asks)}” from {asks.flag_from.toFixed(2)}: {levelWord(asks.level)}{:else}
          <span class="text-(--error)">Its answers cannot be read. Edit it and save it again.</span>{/if}
      </dd>
    {:else}
      <dt class="text-(--text-secondary) uppercase tracking-wider text-[10px]">Proposes</dt>
      <dd class="flex flex-wrap gap-1">
        {#each outputs as o, idx (idx)}
          <TagBadge color={o.color} title={o.hint} class="relative z-10 text-[10px]">{o.label}</TagBadge>
        {/each}
      </dd>
    {/if}
    <dt class="text-(--text-secondary) uppercase tracking-wider text-[10px]">Model</dt>
    <dd class="flex flex-wrap items-center gap-1 text-(--text-primary)">
      {#if asks}
        {#if asks.asks}<span class="wrap-anywhere">{asks.asks}{asks.model ? '' : ' (default)'}</span>{/if}
        <TagBadge color="orange" class="text-[10px]">decision model</TagBadge>
        {#if asks.needs_model}
          <span class="basis-full text-(--warning-text)">{!asks.asks ? 'It needs a model. It reads nothing until then.' : asks.model ? 'Not available: the Agent workspace has no access to it, or no route serves it. It reads nothing until then.' : 'The default model is not available.'}</span>
        {/if}
      {:else}
        {#if llm.model}<span class="wrap-anywhere">{llm.model}{llm.from === 'expert' ? '' : llm.from === 'profile' ? ' (the profile’s)' : ' (default)'}</span>{/if}
        <TagBadge color="violet" class="text-[10px]">LLM</TagBadge>
        {#if llm.unusable}
          <span class="basis-full text-(--warning-text)">{!llm.model ? 'It needs a model. It reads nothing until then.' : llm.from === 'expert' ? 'Not available: the Agent workspace has no access to it, or no route serves it. It reads nothing until then.' : llm.from === 'profile' ? 'The model of the profile is not available.' : 'The default model is not available.'}</span>
        {/if}
      {/if}
    </dd>
    {#if !selectable}
      <dt class="text-(--text-secondary) uppercase tracking-wider text-[10px]">Runs in</dt>
      <dd class="text-(--text-primary)" data-testid="expert-runs-in">
        {#each places as place, at (place.id)}{at > 0 ? ', ' : ''}<a href={thref(slug, placeHref(place))} class="hover:text-(--accent) hover:underline">{place.kind === 'expert' ? 'expert' : 'guardrail'} profile {placeLabel(place)}</a>{:else}
          <span class="text-(--text-secondary)">nowhere.</span>
          <a href={thref(slug, live ? '/guardrail' : '/experts?tab=profiles')} class="text-(--accent) hover:underline">Choose {live ? 'a guardrail' : 'an expert'} profile</a>
        {/each}
      </dd>
    {/if}
  </dl>

  {#if hasFooter}
  <div class="mt-auto pt-2 border-t border-(--border) flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-(--text-secondary)">
    {#if !expert.enabled}
      <span class="relative z-10 text-(--warning)" title="Switched off in Definitions: it analyzes nothing, in any profile.">Off everywhere</span>
    {/if}
    {#if !live}
    <span title="Analyses this expert has run: a session analyzed again counts again">{formatCount(expert.sessions_analyzed ?? 0)} sessions analyzed</span>
    <span title={expert.last_processed_at ?? undefined}>
      {expert.last_processed_at ? `analyzed up to ${formatTimeAgo(expert.last_processed_at)}` : 'never run'}
    </span>
    {/if}
    {#if expert.merge_enabled === false && !asks}
      <TagBadge color="amber" class="relative z-10 text-[10px]" title="Pooled analysis off: always runs its own dedicated call">Solo</TagBadge>
    {/if}
    {#if expert.has_memory}
      <TagBadge color="violet" class="relative z-10 text-[10px]" title="Holds notes from earlier cycles">has memory</TagBadge>
    {/if}
  </div>
  {/if}

  {#if actions}
    <div class={['flex flex-wrap items-center gap-3 text-xs', { 'mt-auto': !hasFooter }]}>{@render actions()}</div>
  {/if}
{/snippet}

{#if selectable}
  <!-- The whole card toggles: an empty label stretched over it targets the
       checkbox, so the card's headings and lists stay valid outside a label. -->
  <div
    class="relative flex flex-col gap-3 p-4 rounded-xl border transition-colors bg-(--bg-card)
      {inherited ? '' : 'hover:border-(--accent)'}
      {selected ? 'border-(--accent)' : 'border-(--border)'} {muted ? 'opacity-60' : ''}"
  >
    <label for={inputId} class="absolute inset-0 rounded-xl {inherited ? 'cursor-default' : 'cursor-pointer'}"></label>
    {@render body()}
  </div>
{:else}
  <article
    class="card flex flex-col gap-3 p-4 {muted ? 'opacity-60' : ''}"
  >
    {@render body()}
  </article>
{/if}
