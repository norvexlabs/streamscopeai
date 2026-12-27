<script lang="ts">
  /** The answers of a question that lists them, and which of them are flagged. */
  import { emptyRow, LIMITS, type AnswerRow } from '#lib/expertQuestions.js';
  import TextInput from '#lib/components/forms/TextInput.svelte';

  interface Props {
    kind: 'choice' | 'score';
    rows: AnswerRow[];
    onchange: () => void;
  }
  let { kind, rows = $bindable(), onchange }: Props = $props();

  const word = $derived(kind === 'choice' ? 'Option' : 'Level');
</script>

<div class="space-y-2" data-testid="expert-answers">
  {#each rows as row, at (at)}
    <div class="flex items-center gap-2" data-testid="expert-answer">
      <div class="flex-1 min-w-0">
        <TextInput aria-label={`${word} ${at + 1}`} bind:value={row.text} oninput={onchange} placeholder={`${word} ${at + 1}`} />
      </div>
      {#if kind === 'choice'}
        <div class="flex-1 min-w-0">
          <TextInput aria-label={`${word} ${at + 1}: what it means`} bind:value={row.description} oninput={onchange} placeholder="What it means (optional)" />
        </div>
      {/if}
      <label class="flex items-center gap-1.5 text-xs text-(--text-secondary) shrink-0">
        <input type="checkbox" bind:checked={row.counts} {onchange} aria-label={`${word} ${at + 1} is flagged`} class="accent-(--accent)" />
        Flagged
      </label>
      <button
        type="button"
        onclick={() => { rows.splice(at, 1); onchange(); }}
        disabled={rows.length <= LIMITS[kind].least}
        aria-label={`Remove ${word.toLowerCase()} ${at + 1}`}
        class="text-xs text-(--error) hover:underline disabled:opacity-50 disabled:no-underline"
      >Remove</button>
    </div>
  {/each}
  <button
    type="button"
    onclick={() => { rows.push(emptyRow()); onchange(); }}
    disabled={rows.length >= LIMITS[kind].most}
    class="text-xs text-(--accent) hover:underline disabled:opacity-50 disabled:no-underline"
  >+ Add {word.toLowerCase()}</button>
</div>
