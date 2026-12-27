<script lang="ts">
  import { adminApi } from '#lib/api-client.js';
  import { extractSettings, extractError, extractErrorCode, updateSettings } from '#lib/api-helpers.js';
  import { useDraft } from '#lib/draft.svelte.js';
  import { toast } from '#lib/toast.svelte.js';
  import SaveRow from '#lib/components/forms/SaveRow.svelte';
  import StoredForm from '#lib/components/forms/StoredForm.svelte';
  import NumberSetting from '#lib/components/forms/NumberSetting.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import { onMount } from 'svelte';

  interface Props {
    /** Optional callback fired after `agent_enabled` is toggled — lets the host
     * page reload its dashboard so flagged-session listings reflect the new
     * agent state. Off by default. */
    onAgentToggled?: () => void | Promise<void>;
  }

  let { onAgentToggled }: Props = $props();

  let agentEnabled = $state(false);
  const interval = useDraft({ secs: 3600 });
  const cooldown = useDraft({ mins: 30 });
  let savingInterval = $state(false);
  let savingCooldown = $state(false);
  let runWindowEnabled = $state(false);
  let runWindowStart = $state(22);
  let runWindowEnd = $state(6);
  /** One change of the window at a time: each sends all three values. */
  let savingWindow = $state(false);
  /** The run window as stored: a refused change goes back to it. */
  let storedWindow = { enabled: false, start: 22, end: 6 };
  let settingsLoading = $state(true);
  let loadError = $state('');

  // Local-timezone preview of the configured UTC window — helpful since the
  // setting is stored as UTC but operators usually think in local time.
  const localWindowPreview = $derived.by(() => {
    if (!runWindowEnabled) return '';
    const fmt = (utcHour: number) => {
      const d = new Date();
      d.setUTCHours(utcHour, 0, 0, 0);
      return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
    };
    return `Local time: ${fmt(runWindowStart)} → ${fmt(runWindowEnd)}`;
  });

  async function loadSettings() {
    settingsLoading = true;
    const { data, error: err } = await adminApi.GET('/api/v1/admin/settings');
    loadError = err ? extractError(err) : '';
    if (data) {
      const s = extractSettings(data);
      agentEnabled = s.agent_enabled === true;
      interval.seed({ secs: s.agent_interval_secs ?? 3600 });
      cooldown.seed({ mins: s.agent_session_cooldown_mins ?? 30 });
      storedWindow = {
        enabled: s.agent_run_window_enabled === true,
        start: s.agent_run_window_start_hour_utc ?? 22,
        end: s.agent_run_window_end_hour_utc ?? 6,
      };
      showStoredWindow();
    }
    settingsLoading = false;
  }

  function showStoredWindow() {
    runWindowEnabled = storedWindow.enabled;
    runWindowStart = storedWindow.start;
    runWindowEnd = storedWindow.end;
  }

  async function saveAgentEnabled(next: boolean): Promise<boolean> {
    const { error: err } = await updateSettings({ agent_enabled: next });
    if (err) {
      toast.error('Failed to save', { body: extractError(err), code: extractErrorCode(err) ?? undefined });
      return false;
    }
    toast.success(next ? 'Agent enabled' : 'Agent disabled');
    void onAgentToggled?.();
    return true;
  }

  async function saveInterval() {
    savingInterval = true;
    const sent = interval.snapshot();
    const { error: err } = await updateSettings({ agent_interval_secs: sent.secs });
    if (err) {
      toast.error('Failed to save interval', { body: extractError(err), code: extractErrorCode(err) ?? undefined });
    } else {
      interval.saved(sent);
      toast.success('Interval saved');
    }
    savingInterval = false;
  }

  async function saveCooldown() {
    savingCooldown = true;
    const sent = cooldown.snapshot();
    const { error: err } = await updateSettings({ agent_session_cooldown_mins: sent.mins });
    if (err) {
      toast.error('Failed to save cooldown', { body: extractError(err), code: extractErrorCode(err) ?? undefined });
    } else {
      cooldown.saved(sent);
      toast.success('Cooldown saved');
    }
    savingCooldown = false;
  }

  async function saveRunWindow(enabled: boolean): Promise<boolean> {
    const next = { enabled, start: runWindowStart, end: runWindowEnd };
    savingWindow = true;
    const { error: err } = await updateSettings({
      agent_run_window_enabled: next.enabled,
      agent_run_window_start_hour_utc: next.start,
      agent_run_window_end_hour_utc: next.end,
    });
    savingWindow = false;
    if (err) {
      showStoredWindow();
      toast.error('Failed to save run window', { body: extractError(err), code: extractErrorCode(err) ?? undefined });
      return false;
    }
    storedWindow = next;
    toast.success('Run window saved');
    return true;
  }

  onMount(() => {
    loadSettings();
  });
</script>

<section>
  <div class="mb-4">
    <h3 class="text-lg font-semibold text-(--text-primary)">Agent Settings</h3>
    <p class="text-xs text-(--text-secondary) mt-0.5">Configure the background agent that analyzes sessions and proposes transform programs. Its default models are on the Experts page (Experts → Definitions).</p>
  </div>

  <StoredForm loading={settingsLoading} error={loadError} onretry={loadSettings}>
    <div class="card p-5 mb-4">
      <ToggleSetting
        label="Enable Agent"
        description="When enabled, the agent periodically analyzes sessions through expert lenses — flagging alerts, proposing transforms and tool rules, and detecting session linkage"
        bind:value={agentEnabled}
        save={saveAgentEnabled}
      />
    </div>

    <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
      <div class="card p-5">
        <NumberSetting
          label="Analysis Interval"
          description="Seconds between analysis cycles"
          bind:value={interval.value.secs}
          min={60}
          max={86400}
          unit="sec"
        />
        <SaveRow draft={interval} saving={savingInterval} onsave={saveInterval} />
      </div>

      <div class="card p-5">
        <NumberSetting
          label="Session Cooldown"
          description="Minutes of inactivity before a session is eligible for analysis (0 = immediate)"
          bind:value={cooldown.value.mins}
          min={0}
          max={1440}
          unit="min"
        />
        <SaveRow draft={cooldown} saving={savingCooldown} onsave={saveCooldown} />
      </div>

      <div class="card p-5 md:col-span-2">
        <ToggleSetting
          label="Restrict to Run Window"
          description="When enabled, the agent only runs analysis cycles inside the configured UTC hour window. Outside the window, cycles skip with a log line. Useful for reserving on-premise LLM capacity for off-hours."
          bind:value={runWindowEnabled}
          disabled={savingWindow}
          save={saveRunWindow}
        />
        {#if runWindowEnabled}
          <div class="mt-4 grid grid-cols-1 sm:grid-cols-2 gap-4 pt-4 border-t border-(--border)">
            <div>
              <label for="agent-run-window-start" class="block text-xs text-(--text-secondary) mb-1 uppercase tracking-wider">Start hour (UTC)</label>
              <SelectInput
                id="agent-run-window-start"
                bind:value={runWindowStart}
                disabled={savingWindow}
                onchange={() => saveRunWindow(true)}
              >
                {#each Array(24) as _, h (h)}
                  <option value={h}>{h.toString().padStart(2, '0')}:00</option>
                {/each}
              </SelectInput>
            </div>
            <div>
              <label for="agent-run-window-end" class="block text-xs text-(--text-secondary) mb-1 uppercase tracking-wider">End hour (UTC)</label>
              <SelectInput
                id="agent-run-window-end"
                bind:value={runWindowEnd}
                disabled={savingWindow}
                onchange={() => saveRunWindow(true)}
              >
                {#each Array(24) as _, h (h)}
                  <option value={h}>{h.toString().padStart(2, '0')}:00</option>
                {/each}
              </SelectInput>
            </div>
          </div>
          <p class="text-xs text-(--text-secondary) mt-3">
            {#if runWindowStart === runWindowEnd}
              <span class="text-(--warning)">Start and end are equal — window is empty; the agent will never run.</span>
            {:else if runWindowStart < runWindowEnd}
              UTC window: {runWindowStart.toString().padStart(2, '0')}:00 → {runWindowEnd.toString().padStart(2, '0')}:00 ({runWindowEnd - runWindowStart}h).
            {:else}
              UTC window crosses midnight: {runWindowStart.toString().padStart(2, '0')}:00 → {runWindowEnd.toString().padStart(2, '0')}:00 ({24 - runWindowStart + runWindowEnd}h).
            {/if}
            {#if localWindowPreview}
              <br />{localWindowPreview}
            {/if}
          </p>
        {/if}
      </div>
    </div>
  </StoredForm>
</section>
