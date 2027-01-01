<script lang="ts">
  /** Quickstart wizard — the one key of the configuration: a key the member
   *  already has, or a new one. */
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import { m } from '#lib/paraglide/messages.js';
  import { nextName } from '#lib/quickstart.js';
  import type { QuickstartWizard } from './wizard.svelte.js';

  let {
    wizard,
    byokChoice = false,
  }: {
    wizard: QuickstartWizard;
    /** Offer the pass-through form of a new key. */
    byokChoice?: boolean;
  } = $props();

  const uid = $props.id();
  const reused = $derived(wizard.key.keys.find((k) => k.id === wizard.key.reuseKeyId));
</script>

{#snippet choice(mode: 'reuse' | 'mint', label: string)}
  <label class="flex items-center gap-2 text-sm text-(--text-primary)">
    <input type="radio" name="{uid}-mode" value={mode} bind:group={wizard.key.mode} class="accent-(--accent)" />
    {label}
  </label>
{/snippet}

<fieldset class="space-y-2">
  <legend class="mb-1 text-xs font-medium text-(--text-secondary)">{m.portal_qs_api_key()}</legend>
  <FormError
    severity="warning"
    message={wizard.keysFailure ? m.portal_qs_keys_unread({ reason: wizard.keysFailure }) : null}
    data-testid="qs-keys-unread"
  />
  {#if wizard.key.keys.length > 0}{@render choice('reuse', m.portal_qs_reuse_existing_key())}{/if}
  {@render choice('mint', m.portal_qs_mint_new_key())}

  {#if wizard.key.mode === 'reuse' && wizard.key.keys.length > 0}
    <SelectInput bind:value={wizard.key.reuseKeyId} aria-label={m.portal_qs_reuse_existing_key()}>
      {#each wizard.key.keys as k (k.id)}
        <option value={k.id}>{k.name} · {k.key_prefix}… · {k.forward_auth ? 'BYOK' : m.portal_qs_key_standard()}</option>
      {/each}
    </SelectInput>
    <p class="text-xs text-(--text-tertiary)">{m.portal_qs_reuse_key_help()}</p>
    {#if reused?.made_by_other}
      <p class="text-xs text-(--warning-text)" data-testid="key-made-by-other">{m.portal_qs_key_made_by_other()}</p>
    {/if}
  {:else}
    <FormField label={m.portal_comp_key_name()} for="{uid}-name" help={m.portal_qs_mint_name_help()}>
      <TextInput
        id="{uid}-name"
        bind:value={wizard.key.keyName}
        placeholder={nextName(wizard.client?.id ?? '', wizard.key.keys)}
      />
    </FormField>
    {#if byokChoice}
      <div class="text-sm">
        <ToggleSetting
          label={m.portal_qs_byok_fwd_label()}
          description={wizard.key.forwardAuth ? m.portal_qs_byok_fwd_help_llm() : undefined}
          bind:value={wizard.key.forwardAuth}
        />
      </div>
    {/if}
  {/if}
</fieldset>
