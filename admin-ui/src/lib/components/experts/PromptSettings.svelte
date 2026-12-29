<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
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
  <summary class="cursor-pointer select-none text-(--text-secondary) hover:text-(--text-primary)">{m.expert_more()}</summary>
  <div class="mt-3 space-y-4">
    <FormField label={m.expert_given()} help={m.expert_given_help()}>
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
      label={m.expert_pooled()}
      description={m.expert_pooled_help()}
      bind:value={form.pooled}
      onValueChange={onchange}
    />
    <FormField label={m.expert_color()}>
      <div class="flex items-center gap-2 flex-wrap">
        <button
          type="button"
          onclick={() => { form.color = ''; onchange(); }}
          aria-pressed={form.color === ''}
          aria-label={m.expert_no_color()}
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
