<script lang="ts">
  import { adminApi } from '#lib/api-client.js';
  import { extractSettings, extractError, extractErrorCode, updateSettings } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import SaveRow from '#lib/components/forms/SaveRow.svelte';
  import StoredForm from '#lib/components/forms/StoredForm.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import { useDraft } from '#lib/draft.svelte.js';
  import HelpTooltip from '#lib/components/HelpTooltip.svelte';
  import { onMount } from 'svelte';

  let jsonHealing = $state(true);
  let debugMode = $state(false);
  const timeout = useDraft({ seconds: 300 });
  let loading = $state(true);
  let loadError = $state('');
  let saving = $state(false);

  async function loadConfig() {
    loading = true;
    const { data, error: err } = await adminApi.GET('/api/v1/admin/settings');
    loadError = err ? extractError(err) : '';
    if (data) {
      const s = extractSettings(data);
      jsonHealing = s.healing_enabled ?? true;
      debugMode = s.debug_mode ?? false;
      timeout.seed({ seconds: s.stream_idle_timeout_secs ?? 300 });
    }
    loading = false;
  }

  async function saveSwitch(name: string, change: { healing_enabled: boolean } | { debug_mode: boolean }): Promise<boolean> {
    const { error: err } = await updateSettings(change);
    if (err) {
      toast.error(`Failed to save ${name}`, { body: extractError(err), code: extractErrorCode(err) ?? undefined });
      return false;
    }
    toast.success(`${name} saved`);
    return true;
  }

  async function handleSaveTimeout() {
    saving = true;
    const sent = timeout.snapshot();
    const { error: err } = await updateSettings({ stream_idle_timeout_secs: sent.seconds });
    if (err) {
      toast.error('Failed to save stream timeout', { body: extractError(err), code: extractErrorCode(err) ?? undefined });
    } else {
      timeout.saved(sent);
      toast.success('Stream timeout saved');
    }
    saving = false;
  }

  onMount(loadConfig);
</script>

<div class="space-y-4">
  <h3 class="text-lg font-semibold text-(--text-primary)">Proxy Configuration</h3>

  <StoredForm {loading} error={loadError} onretry={loadConfig}>
  <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
    <div class="card p-5">
      <ToggleSetting
        label="JSON Healing"
        description="Auto-repair malformed JSON in structured responses"
        bind:value={jsonHealing}
        save={(next) => saveSwitch('JSON Healing', { healing_enabled: next })}
      />
    </div>
    <div class="card p-5">
      <ToggleSetting
        label="Debug Mode"
        description="Add debug headers and echo diagnostic info in responses"
        bind:value={debugMode}
        save={(next) => saveSwitch('Debug Mode', { debug_mode: next })}
      />
    </div>
  </div>

  <div class="card p-5">
    <div class="flex items-center justify-between">
      <div>
        <p class="font-medium text-(--text-primary) inline-flex items-center gap-1.5">
          SSE Stream Idle Timeout
          <HelpTooltip body="Resets on every chunk the upstream sends. If silence exceeds this window the proxy aborts the stream with a 504-equivalent error and stamps a streaming_idle_timeout audit badge. Raise it for chatty MCP servers, lower it to fail fast on stuck upstreams." />
        </p>
        <p class="text-xs text-(--text-secondary) mt-0.5">Max seconds to wait between SSE chunks before aborting</p>
      </div>
      <div class="flex items-center gap-2 shrink-0 ml-4">
        <input bind:value={timeout.value.seconds} type="number" aria-label="SSE stream idle timeout, in seconds" min="30" max="3600" class="w-20 px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm text-right" />
        <span class="text-xs text-(--text-secondary)">sec</span>
      </div>
    </div>
    <SaveRow draft={timeout} {saving} onsave={handleSaveTimeout} />
  </div>
  </StoredForm>
</div>
