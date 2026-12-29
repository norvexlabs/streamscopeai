<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  // Settings → Agent: one form over several cards, behind one save bar.
  import { windowText } from '#lib/agentSettings.js';
  import { useSettingsForm } from '#lib/settingsForm.svelte.js';
  import { localeTag } from '#lib/formatters.js';
  import RichText from '#lib/components/RichText.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import SaveBar from '#lib/components/forms/SaveBar.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import StoredForm from '#lib/components/forms/StoredForm.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import { thref } from '#lib/tenant.js';
  import { page } from '$app/state';
  import { onMount } from 'svelte';

  const HOURS = Array.from({ length: 24 }, (_, h) => h);

  const INTERVAL_SECS = { min: 60 };
  const COOLDOWN_MINS = { min: 0 };

  const form = useSettingsForm(m.settings_agent_name(), {
    agent_enabled: false,
    agent_interval_secs: 3600,
    agent_session_cooldown_mins: 30,
    agent_run_window_enabled: false,
    agent_run_window_start_hour_utc: 22,
    agent_run_window_end_hour_utc: 6,
  });

  const intervalError = $derived(form.range('agent_interval_secs', INTERVAL_SECS));
  const cooldownError = $derived(form.range('agent_session_cooldown_mins', COOLDOWN_MINS));
  const runWindow = $derived(windowText(form.value.agent_run_window_start_hour_utc, form.value.agent_run_window_end_hour_utc));

  /** An hour of UTC on this computer's clock. */
  function localTime(utcHour: number): string {
    const d = new Date();
    d.setUTCHours(utcHour, 0, 0, 0);
    return d.toLocaleTimeString(localeTag(), { hour: '2-digit', minute: '2-digit' });
  }

  onMount(form.load);
</script>

<section>
  <div class="mb-4">
    <h3 class="text-lg font-semibold text-(--text-primary)">{m.settings_agent_title()}</h3>
    <p class="text-xs text-(--text-secondary) mt-0.5">
      <RichText text={m.settings_agent_intro()} links={{ experts: thref(page.params.slug ?? '', '/experts?tab=experts') }} />
    </p>
  </div>

  <StoredForm loading={form.loading} error={form.loadError} onretry={form.load}>
    <div class="space-y-4">
      <div class="card p-5">
        <ToggleSetting
          label={m.settings_agent_enable()}
          description={m.settings_agent_enable_help()}
          bind:value={form.value.agent_enabled}
        />
      </div>

      <div class="card p-5 grid gap-5 md:grid-cols-2">
        <FormField label={m.settings_agent_interval()} for="agent-interval" help={m.settings_agent_interval_help()} error={intervalError}>
          <NumberInput id="agent-interval" bind:value={form.value.agent_interval_secs} min={INTERVAL_SECS.min} step={1} />
        </FormField>
        <FormField label={m.settings_agent_cooldown()} for="agent-cooldown" help={m.settings_agent_cooldown_help()} error={cooldownError}>
          <NumberInput id="agent-cooldown" bind:value={form.value.agent_session_cooldown_mins} min={COOLDOWN_MINS.min} step={1} />
        </FormField>
      </div>

      <div class="card p-5">
        <ToggleSetting
          label={m.settings_agent_window()}
          description={m.settings_agent_window_help()}
          bind:value={form.value.agent_run_window_enabled}
        />
        {#if form.value.agent_run_window_enabled}
          <div class="mt-4 pt-4 border-t border-(--border) grid gap-5 sm:grid-cols-2">
            <FormField label={m.settings_agent_window_start()} for="agent-run-window-start">
              <SelectInput id="agent-run-window-start" bind:value={form.value.agent_run_window_start_hour_utc}>
                {#each HOURS as h (h)}<option value={h}>{String(h).padStart(2, '0')}:00</option>{/each}
              </SelectInput>
            </FormField>
            <FormField label={m.settings_agent_window_end()} for="agent-run-window-end">
              <SelectInput id="agent-run-window-end" bind:value={form.value.agent_run_window_end_hour_utc}>
                {#each HOURS as h (h)}<option value={h}>{String(h).padStart(2, '0')}:00</option>{/each}
              </SelectInput>
            </FormField>
          </div>
          <p class="text-xs mt-3 {runWindow.never ? 'text-(--warning)' : 'text-(--text-secondary)'}">
            {runWindow.text}
            {#if !runWindow.never}{m.settings_agent_window_local({ start: localTime(form.value.agent_run_window_start_hour_utc), end: localTime(form.value.agent_run_window_end_hour_utc) })}{/if}
          </p>
        {/if}
      </div>
    </div>

    {#if form.draft.dirty}
      <SaveBar saving={form.saving} problem={intervalError || cooldownError ? m.common_correct_marked() : null} data-testid="settings-save-bar" ondiscard={() => form.draft.discard()} onsave={form.save} />
    {/if}
  </StoredForm>
</section>
