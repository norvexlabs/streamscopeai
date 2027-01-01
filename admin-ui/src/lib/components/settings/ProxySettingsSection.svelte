<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import FormField from '#lib/components/forms/FormField.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import SaveBar from '#lib/components/forms/SaveBar.svelte';
  import SettingRows from '#lib/components/forms/SettingRows.svelte';
  import StoredForm from '#lib/components/forms/StoredForm.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import HelpTooltip from '#lib/components/HelpTooltip.svelte';
  import { useSettingsForm } from '#lib/settingsForm.svelte.js';
  import { onMount } from 'svelte';

  const form = useSettingsForm(m.settings_proxy_name(), ['healing_enabled', 'debug_mode', 'stream_idle_timeout_secs']);
  const timeoutError = $derived(form.range('stream_idle_timeout_secs'));

  onMount(form.load);
</script>

<div class="space-y-4">
  <h3 class="text-lg font-semibold text-(--text-primary)">{m.settings_proxy_title()}</h3>

  <StoredForm loading={form.loading} error={form.loadError} onretry={form.load}>
    <div class="card">
      <SettingRows>
        <ToggleSetting
          label={m.settings_proxy_healing()}
          description={m.settings_proxy_healing_help()}
          bind:value={form.value.healing_enabled}
        />
        <ToggleSetting
          label={m.settings_proxy_debug()}
          description={m.settings_proxy_debug_help()}
          bind:value={form.value.debug_mode}
        />
      </SettingRows>
    </div>

    <div class="card p-5">
      <FormField
        label={m.settings_proxy_idle()}
        for="stream-idle-timeout"
        help={m.settings_proxy_idle_help()}
        error={timeoutError}
        class="max-w-xs"
      >
        {#snippet hint()}
          <HelpTooltip body={m.settings_proxy_idle_hint()} />
        {/snippet}
        <NumberInput id="stream-idle-timeout" bind:value={form.value.stream_idle_timeout_secs} {...form.ranges?.stream_idle_timeout_secs} />
      </FormField>
    </div>

    {#if form.draft.dirty}
      <SaveBar saving={form.saving} problem={timeoutError ? m.common_correct_marked() : null} data-testid="settings-save-bar" ondiscard={() => form.draft.discard()} onsave={form.save} />
    {/if}
  </StoredForm>
</div>
