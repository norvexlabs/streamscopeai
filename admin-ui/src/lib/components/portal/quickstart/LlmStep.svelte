<script lang="ts">
  /** Quickstart wizard — the provider the configuration starts with, and the key. */
  import RichText from '#lib/components/RichText.svelte';
  import ExpiryPicker from '#lib/components/forms/ExpiryPicker.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import { groupIndexFor, offersOpenAiAndAnthropic } from '#lib/clientTemplates.js';
  import { m } from '#lib/paraglide/messages.js';
  import { templateNeedsMcp } from '#lib/quickstart.js';
  import KeyPicker from './KeyPicker.svelte';
  import StepHead from './StepHead.svelte';
  import WorkspaceLine from './WorkspaceLine.svelte';
  import type { QuickstartWizard } from './wizard.svelte.js';

  let { wizard }: { wizard: QuickstartWizard } = $props();

  const uid = $props.id();
  const templates = $derived(wizard.client?.templates ?? []);
</script>

<div class="max-w-2xl space-y-4">
  <StepHead back={m.portal_qs_back()} onback={() => wizard.goBack()} client={wizard.client?.label} />

  <div class="card space-y-4 p-4">
    {#if wizard.llmGroups.length > 1}
      <FormField label={m.portal_qs_snippet_variant()} for="{uid}-variant">
        <SelectInput
          id="{uid}-variant"
          value={groupIndexFor(templates, wizard.templateIndex)}
          onchange={(e) => wizard.pickVariant(Number((e.target as HTMLSelectElement).value))}
        >
          {#each wizard.llmGroups as g (g.index)}
            <option value={g.index}>{g.label}</option>
          {/each}
        </SelectInput>
        {#if offersOpenAiAndAnthropic(templates)}
          <p class="mt-1 text-xs text-(--text-tertiary)" data-testid="variant-help">{m.portal_qs_snippet_variant_help()}</p>
        {/if}
      </FormField>
    {/if}

    <WorkspaceLine {wizard} />

    <FormField label={m.portal_qs_downstream_provider()} for="{uid}-provider">
      <SelectInput id="{uid}-provider" bind:value={wizard.llmProviderId}>
        <option value="">{m.portal_qs_pick_provider_option()}</option>
        {#each wizard.providers as p (p.id)}
          <option value={p.id}>{p.name} · {p.routeCount} {p.routeCount === 1 ? m.portal_qs_model() : m.portal_qs_models()}</option>
        {/each}
        {#if wizard.byokProviders.length > 0}
          <optgroup label={m.portal_qs_byok_passthrough_group()}>
            {#each wizard.byokProviders as p (p.id)}
              <option value={p.id}>{p.name} · {m.portal_qs_byok_own_key()}</option>
            {/each}
          </optgroup>
        {/if}
      </SelectInput>
      {#snippet help()}
        {#if wizard.selectedIsByok}<RichText text={m.portal_qs_byok_help()} />{:else}{m.portal_qs_provider_help()}{/if}
      {/snippet}
    </FormField>

    <KeyPicker {wizard} byokChoice />

    {#if wizard.key.mode === 'mint'}
      <ExpiryPicker bind:value={wizard.expiryChoice} bind:customValue={wizard.customExpiry} problem={wizard.expiryProblem} />
    {/if}
  </div>

  <button type="button" onclick={() => void wizard.nextFromLlm()} disabled={wizard.rendering} class="btn-primary">
    {#if templateNeedsMcp(wizard.template)}
      {m.portal_qs_continue()}
    {:else}
      {wizard.rendering ? m.portal_qs_rendering() : m.portal_qs_render_snippet()}
    {/if}
  </button>
</div>
