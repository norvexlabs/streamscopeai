<script lang="ts">
  /**
   * What the gateway asks of where a person's requests come from, and how long
   * a run's key and its sign-in last. Every change saves at once; Enforce,
   * which refuses requests that pass today, asks first. Mounted per saved
   * settings (`{#key}`), so a save shows what was stored; a refused one puts
   * the stored value back.
   */
  import IconTile from '#lib/components/IconTile.svelte';
  import SegmentedControl from '#lib/components/forms/SegmentedControl.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import { ask } from '#lib/ask.svelte.js';
  import { hourChoices, REQUIREMENTS, type Requirement } from '#lib/sandboxRequirement.js';
  import type { components } from '#lib/generated/api-types.js';
  import RichText from '#lib/components/RichText.svelte';
  import { m } from '#lib/paraglide/messages.js';

  type Settings = components['schemas']['SandboxSettings'];
  type Patch = components['schemas']['SandboxSettingsPatch'];
  interface Props {
    settings: Settings;
    disabled: boolean;
    /** Saves the change; whether it was saved. */
    onsave: (patch: Patch) => Promise<boolean>;
  }

  let { settings, disabled, onsave }: Props = $props();

  // svelte-ignore state_referenced_locally
  let mode = $state<Requirement>(settings.requirement);
  const explained = $derived(REQUIREMENTS.find((r) => r.value === mode)?.explained ?? '');

  async function pick(next: Requirement) {
    const agreed = !disabled && (next !== 'enforce'
      || (await ask({ title: m.sandbox_req_confirm_title(), message: m.sandbox_req_confirm_body(), confirmLabel: m.sandbox_req_enforce(), destructive: true })));
    if (!agreed || !(await onsave({ requirement: next }))) mode = settings.requirement;
  }
</script>

<div class="card px-5 py-4 space-y-3" data-testid="sandbox-requirement">
  <div class="flex items-start justify-between gap-4">
    <div class="flex items-start gap-3 min-w-0">
      <IconTile name="sandbox" />
      <div class="min-w-0">
        <h3 class="text-sm font-semibold text-(--text-primary)">{m.sandbox_req_title()}</h3>
        <p class="text-xs text-(--text-secondary) mt-0.5">{explained}</p>
      </div>
    </div>
    <SegmentedControl label={m.sandbox_req_title()} bind:value={mode} options={REQUIREMENTS} onchange={(next) => void pick(next)} />
  </div>
  {#if settings.requirement !== 'off'}
    <p class="text-xs text-(--text-secondary)">
      <RichText text={m.sandbox_req_intro()} />
    </p>
    <div class="grid sm:grid-cols-2 gap-4">
      <FormField label={m.sandbox_req_run_hours()} for="sandbox-run-hours" help={m.sandbox_req_run_hours_help()}>
        <SelectInput id="sandbox-run-hours" value={String(settings.run_key_hours)} {disabled} save={(v) => onsave({ run_key_hours: Number(v) })}>
          {#each hourChoices([1, 2, 4, 8, 12], settings.run_key_hours) as c (c.value)}
            <option value={c.value}>{c.label}</option>
          {/each}
        </SelectInput>
      </FormField>
      <FormField label={m.sandbox_req_sign_in_hours()} for="sandbox-sign-in-hours">
        <SelectInput id="sandbox-sign-in-hours" value={String(settings.sign_in_hours)} {disabled} save={(v) => onsave({ sign_in_hours: Number(v) })}>
          {#each hourChoices([8, 12, 24, 72, 168, 720], settings.sign_in_hours) as c (c.value)}
            <option value={c.value}>{c.label}</option>
          {/each}
        </SelectInput>
        {#snippet help()}<RichText text={m.sandbox_req_sign_in_hours_help()} />{/snippet}
      </FormField>
    </div>
  {/if}
</div>
