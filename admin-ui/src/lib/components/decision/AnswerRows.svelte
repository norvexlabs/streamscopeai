<script lang="ts">
  /** The answers of a question that lists them: which are a problem, and from what
   *  probability. */
  import { emptyRow, LIMITS, type AnswerRow } from '#lib/questions.js';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import AnswerTable from './AnswerTable.svelte';

  interface Props {
    kind: 'choice' | 'score';
    rows: AnswerRow[];
    onchange: () => void;
  }
  let { kind, rows = $bindable(), onchange }: Props = $props();
</script>

<div class="space-y-2" data-testid="question-answers">
  <AnswerTable help="The model shares 100% between these answers. If several are problems, use lower numbers.">
    {#snippet rows()}
      {@render lines()}
    {/snippet}
  </AnswerTable>
  <button
    type="button"
    onclick={() => { rows.push(emptyRow()); onchange(); }}
    disabled={rows.length >= LIMITS[kind].most}
    class="text-xs text-(--accent) hover:underline disabled:opacity-50 disabled:no-underline"
  >+ Add an answer</button>
</div>

{#snippet lines()}
  {#each rows as row, at (at)}
    <tr data-testid="question-answer" class="align-top">
      <td class="py-1.5 pr-3">
        <TextInput aria-label={`Answer ${at + 1}`} bind:value={row.text} oninput={onchange} placeholder={`Answer ${at + 1}`} />
        {#if kind === 'choice'}
          <TextInput class="mt-1" aria-label={`Answer ${at + 1}: what it means`} bind:value={row.description} oninput={onchange} placeholder="What it means (optional)" />
        {/if}
      </td>
      <td class="py-1.5 pr-3">
        <input type="checkbox" bind:checked={row.problem} {onchange} aria-label={`Answer ${at + 1} is a problem`} class="mt-2.5 accent-(--accent)" />
      </td>
      <td class="py-1.5">
        {#if row.problem}
          <NumberInput aria-label={`Answer ${at + 1}: a problem from`} bind:value={row.from} oninput={onchange} min={0.01} max={1} step={0.01} />
        {/if}
      </td>
      <td class="py-1.5 pl-3 text-right">
        <button
          type="button"
          onclick={() => { rows.splice(at, 1); onchange(); }}
          disabled={rows.length <= LIMITS[kind].least}
          aria-label={`Remove answer ${at + 1}`}
          class="mt-2 text-xs text-(--error) hover:underline disabled:opacity-50 disabled:no-underline"
        >Remove</button>
      </td>
    </tr>
  {/each}
{/snippet}
