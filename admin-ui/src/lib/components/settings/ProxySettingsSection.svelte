<script lang="ts">
  import FormField from '#lib/components/forms/FormField.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import SaveBar from '#lib/components/forms/SaveBar.svelte';
  import SettingRows from '#lib/components/forms/SettingRows.svelte';
  import StoredForm from '#lib/components/forms/StoredForm.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import HelpTooltip from '#lib/components/HelpTooltip.svelte';
  import { useSettingsForm } from '#lib/settingsForm.svelte.js';
  import { onMount } from 'svelte';

  const form = useSettingsForm('proxy settings', { healing_enabled: true, debug_mode: false, stream_idle_timeout_secs: 300 });
  const timeoutError = $derived(form.range('stream_idle_timeout_secs', { min: 1 }));

  onMount(form.load);
</script>

<div class="space-y-4">
  <h3 class="text-lg font-semibold text-(--text-primary)">Proxy Configuration</h3>

  <StoredForm loading={form.loading} error={form.loadError} onretry={form.load}>
    <div class="card">
      <SettingRows>
        <ToggleSetting
          label="JSON Healing"
          description="Auto-repair malformed JSON in structured responses"
          bind:value={form.value.healing_enabled}
        />
        <ToggleSetting
          label="Debug Mode"
          description="Add debug headers and echo diagnostic info in responses"
          bind:value={form.value.debug_mode}
        />
      </SettingRows>
    </div>

    <div class="card p-5">
      <FormField
        label="SSE stream idle timeout (seconds)"
        for="stream-idle-timeout"
        help="Max seconds to wait between SSE chunks before aborting"
        error={timeoutError}
        class="max-w-xs"
      >
        {#snippet hint()}
          <HelpTooltip body="Resets on every chunk the upstream sends. If silence exceeds this window the proxy aborts the stream with a 504-equivalent error and stamps a streaming_idle_timeout audit badge. Raise it for chatty MCP servers, lower it to fail fast on stuck upstreams." />
        {/snippet}
        <NumberInput id="stream-idle-timeout" bind:value={form.value.stream_idle_timeout_secs} min={1} />
      </FormField>
    </div>

    {#if form.draft.dirty}
      <SaveBar saving={form.saving} problem={timeoutError ? 'Correct the value marked above.' : null} data-testid="settings-save-bar" ondiscard={() => form.draft.discard()} onsave={form.save} />
    {/if}
  </StoredForm>
</div>
