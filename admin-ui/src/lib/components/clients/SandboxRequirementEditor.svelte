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
        <p class="font-medium text-(--text-primary)">Ask for the sandbox</p>
        <p class="text-xs text-(--text-secondary) mt-0.5">{explained}</p>
      </div>
    </div>
    <SegmentedControl label="Ask for the sandbox" bind:value={mode} options={REQUIREMENTS} onchange={pick} />
  </div>
  {#if settings.requirement !== 'off'}
    <p class="text-xs text-(--text-secondary)">
      Developers run <code>ssai sync</code> once so that their tools use each run's own key. A guard against mistakes, not
      against the owner of the machine: <code>ssai</code> states the sandbox, and nothing proves it.
    </p>
    <div class="grid sm:grid-cols-2 gap-4">
      <label class="block">
        <span class="text-xs text-(--text-primary)">A run lasts at most</span>
        <span class="block text-xs text-(--text-secondary) mb-1.5">
          For tools that read their key once, at start. Others renew it by themselves.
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
        <span class="text-xs text-(--text-primary)">Ask developers to sign in again after</span>
        <span class="block text-xs text-(--text-secondary) mb-1.5">
          <code>ssai run</code> opens the sign-in page when the last sign-in is older.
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
  title="Refuse requests from outside the sandbox"
  message="In the workspaces on this profile, the gateway refuses a person's request unless it comes from ssai run in a sandbox, and any app that sends each person's own sign-in. Observe first: in the Audit Log, open Badges and click Sandbox twice. When no request of a person is in the list any more, nobody is cut off."
  confirmLabel="Enforce"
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
