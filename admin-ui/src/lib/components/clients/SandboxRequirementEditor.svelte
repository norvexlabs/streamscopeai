<script lang="ts">
  /**
   * What the gateway asks of where a person's requests come from, and how long
   * a run's key and its sign-in last. Every change saves at once; Enforce,
   * which refuses requests that pass today, asks first. Mounted per saved
   * settings (`{#key}`), so a save shows what was stored; a refused one puts
   * the stored values back.
   */
  import IconTile from '#lib/components/IconTile.svelte';
  import SegmentedControl from '#lib/components/forms/SegmentedControl.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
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
  // svelte-ignore state_referenced_locally
  let runHours = $state(String(settings.run_key_hours));
  // svelte-ignore state_referenced_locally
  let signInHours = $state(String(settings.sign_in_hours));
  let confirming = $state(false);
  const explained = $derived(REQUIREMENTS.find((r) => r.value === mode)?.explained ?? '');

  function pick(next: Requirement) {
    if (disabled) {
      mode = settings.requirement;
    } else if (next === 'enforce') {
      confirming = true;
    } else {
      void save({ requirement: next });
    }
  }

  async function save(patch: Patch) {
    if (await onsave(patch)) return;
    mode = settings.requirement;
    runHours = String(settings.run_key_hours);
    signInHours = String(settings.sign_in_hours);
  }

  function hours(e: Event): number {
    return Number((e.currentTarget as HTMLSelectElement).value);
  }
</script>

<div class="rounded-lg border border-(--border) bg-(--bg-card) px-5 py-4 space-y-3" data-testid="sandbox-requirement">
  <div class="flex items-start justify-between gap-4">
    <div class="flex items-start gap-3 min-w-0">
      <IconTile name="sandbox" />
      <div class="min-w-0">
        <p class="font-medium text-(--text-primary)">{m.sandbox_req_title()}</p>
        <p class="text-xs text-(--text-secondary) mt-0.5">{explained}</p>
      </div>
    </div>
    <SegmentedControl label={m.sandbox_req_title()} bind:value={mode} options={REQUIREMENTS} onchange={pick} />
  </div>
  {#if settings.requirement !== 'off'}
    <p class="text-xs text-(--text-secondary)">
      <RichText text={m.sandbox_req_intro()} codeClass="" />
    </p>
    <div class="grid sm:grid-cols-2 gap-4">
      <label class="block">
        <span class="text-xs text-(--text-primary)">{m.sandbox_req_run_hours()}</span>
        <span class="block text-xs text-(--text-secondary) mb-1.5">
          {m.sandbox_req_run_hours_help()}
        </span>
        <SelectInput
          bind:value={runHours}
          {disabled}
          onchange={(e: Event) => void save({ run_key_hours: hours(e) })}
        >
          {#each hourChoices([1, 2, 4, 8, 12], settings.run_key_hours) as c (c.value)}
            <option value={c.value}>{c.label}</option>
          {/each}
        </SelectInput>
      </label>
      <label class="block">
        <span class="text-xs text-(--text-primary)">{m.sandbox_req_sign_in_hours()}</span>
        <span class="block text-xs text-(--text-secondary) mb-1.5">
          <RichText text={m.sandbox_req_sign_in_hours_help()} codeClass="" />
        </span>
        <SelectInput
          bind:value={signInHours}
          {disabled}
          onchange={(e: Event) => void save({ sign_in_hours: hours(e) })}
        >
          {#each hourChoices([8, 12, 24, 72, 168, 720], settings.sign_in_hours) as c (c.value)}
            <option value={c.value}>{c.label}</option>
          {/each}
        </SelectInput>
      </label>
    </div>
  {/if}
</div>

<ConfirmDialog
  open={confirming}
  title={m.sandbox_req_confirm_title()}
  message={m.sandbox_req_confirm_body()}
  confirmLabel={m.sandbox_req_enforce()}
  destructive
  onconfirm={() => {
    confirming = false;
    void save({ requirement: 'enforce' });
  }}
  oncancel={() => {
    confirming = false;
    mode = settings.requirement;
  }}
/>
