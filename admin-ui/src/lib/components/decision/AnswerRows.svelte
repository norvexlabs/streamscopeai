<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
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
  <AnswerTable help={m.answer_rows_help()}>
    {#snippet rows()}
      {@render lines()}
    {/snippet}
  </AnswerTable>
  <button
    type="button"
    onclick={() => { rows.push(emptyRow()); onchange(); }}
    disabled={rows.length >= LIMITS[kind].most}
    class="text-xs text-(--accent) hover:underline disabled:opacity-50 disabled:no-underline"
  >{m.answer_add()}</button>
</div>

{#snippet lines()}
  {#each rows as row, at (at)}
    <tr data-testid="question-answer" class="align-top">
      <td class="py-1.5 pr-3">
        <TextInput aria-label={m.answer_n({ n: at + 1 })} bind:value={row.text} oninput={onchange} placeholder={m.answer_n({ n: at + 1 })} />
        {#if kind === 'choice'}
          <TextInput class="mt-1" aria-label={m.answer_n_meaning({ n: at + 1 })} bind:value={row.description} oninput={onchange} placeholder={m.answer_meaning()} />
        {/if}
      </td>
      <td class="py-1.5 pr-3">
        <input type="checkbox" bind:checked={row.problem} {onchange} aria-label={m.answer_n_problem({ n: at + 1 })} class="mt-2.5 accent-(--accent)" />
      </td>
      <td class="py-1.5">
        {#if row.problem}
          <NumberInput aria-label={m.answer_n_from({ n: at + 1 })} bind:value={row.from} oninput={onchange} min={0.01} max={1} step={0.01} />
        {/if}
      </td>
      <td class="py-1.5 pl-3 text-right">
        <button
          type="button"
          onclick={() => { rows.splice(at, 1); onchange(); }}
          disabled={rows.length <= LIMITS[kind].least}
          aria-label={m.answer_n_remove({ n: at + 1 })}
          class="mt-2 text-xs text-(--error-text) hover:underline disabled:opacity-50 disabled:no-underline"
        >{m.common_remove()}</button>
      </td>
    </tr>
  {/each}
{/snippet}
