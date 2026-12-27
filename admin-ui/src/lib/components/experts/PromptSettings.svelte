<script lang="ts">
  /** The settings of an expert that writes findings which few people change. */
  import { EXPERT_COLORS } from '#lib/constants.js';
  import { inputTypeInfo, PROMPT_INPUT_TYPES } from '#lib/colormaps/experts.js';
  import type { ExpertForm } from '#lib/expertQuestions.js';
  import FormField from '#lib/components/forms/FormField.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';

  let { form = $bindable(), onchange }: { form: ExpertForm; onchange: () => void } = $props();

  function give(type: string, on: boolean) {
    form.inputs = on ? [...form.inputs, type] : form.inputs.filter((t) => t !== type);
    onchange();
  }
</script>

<details class="text-sm">
  <summary class="cursor-pointer select-none text-(--text-secondary) hover:text-(--text-primary)">More settings</summary>
  <div class="mt-3 space-y-4">
    <FormField label="What the prompt is given" help="One session is the usual choice. The others add to it, or replace it.">
      <div class="space-y-1">
        {#each PROMPT_INPUT_TYPES as t (t)}
          <label class="flex items-start gap-2 text-sm text-(--text-primary)">
            <input type="checkbox" checked={form.inputs.includes(t)} onchange={(e) => give(t, e.currentTarget.checked)} class="mt-1 accent-(--accent)" />
            <span>{inputTypeInfo(t).label} <span class="text-xs text-(--text-secondary)">{inputTypeInfo(t).hint}</span></span>
          </label>
        {/each}
      </div>
    </FormField>
    <ToggleSetting
      label="Share calls with other experts"
      description="One call answers for several experts that read the same session with the same model. It costs less. Off: this expert always has a call of its own."
      bind:value={form.pooled}
      onValueChange={onchange}
    />
    <FormField label="Color">
      <div class="flex items-center gap-2 flex-wrap">
        <button
          type="button"
          onclick={() => { form.color = ''; onchange(); }}
          aria-pressed={form.color === ''}
          aria-label="No color"
          class="w-7 h-7 rounded-full border-2 flex items-center justify-center bg-(--bg-primary) {form.color ? 'border-(--border)' : 'border-(--accent)'}"
        ><span class="text-xs text-(--text-secondary)">--</span></button>
        {#each EXPERT_COLORS as c (c.value)}
          <button
            type="button"
            onclick={() => { form.color = c.value; onchange(); }}
            aria-pressed={form.color === c.value}
            aria-label={c.label}
            title={c.label}
            class="w-7 h-7 rounded-full border-2 {form.color === c.value ? 'border-(--text-primary) ring-1 ring-(--accent)' : 'border-transparent'}"
            style="background-color: {c.value}"
          ></button>
        {/each}
      </div>
    </FormField>
  </div>
</details>
