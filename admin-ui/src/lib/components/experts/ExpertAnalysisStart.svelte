<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  /**
   * Where a profile's analysis stands, and the action that restarts it from a
   * date. The cursor is kept per expert and profile, so it moves for every
   * workspace using the profile: the section names them.
   */
  import FormError from '#lib/components/forms/FormError.svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { analyzesAgain, leavesBehind, localDay, localInstant, parseTimeOfDay } from '#lib/analysisStart.js';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import DateInput from '#lib/components/forms/DateInput.svelte';
  import { formatDate, formatDateTime } from '#lib/formatters.js';
  import { toast } from '#lib/toast.svelte.js';
  import type { components } from '#lib/generated/api-types.js';

  type AnalysisStart = components['schemas']['AnalysisStartResponse'];

  interface Props {
    profileId: string;
    /** The Default also covers sessions attributed to no workspace. */
    isDefault: boolean;
    /** Changes when the page saved what this section reads (the profile's experts). */
    reloadKey?: number;
    /** The page holds unsaved expert changes: a restart moves the saved experts only. */
    unsaved?: boolean;
  }

  let { profileId, isDefault, reloadKey = 0, unsaved = false }: Props = $props();

  const opened = localDay(new Date());
  let today = $state(opened);
  let day = $state(opened);
  let time = $state('');
  // The minute the restart uses, as it is read — never the text as typed.
  const shownTime = $derived.by(() => {
    const t = parseTimeOfDay(time);
    return t ? `${String(t.hours).padStart(2, '0')}:${String(t.minutes).padStart(2, '0')}` : '';
  });
  // A time typed but not yet a time of day (`parseTimeOfDay`) is no time
  // at all: the restart waits for it.
  const timeIncomplete = $derived(time.trim() !== '' && !parseTimeOfDay(time));
  let current = $state<AnalysisStart | null>(null);
  let loadError = $state('');
  let confirming = $state(false);
  let saving = $state(false);

  // Today with no time means from now, so what is queued today is dropped; an
  // earlier day with no time starts at its first instant.
  const isToday = $derived(day === today && !time.trim());
  const from = $derived(localInstant(day, time));
  // A time is the admin's own; a notification dates a session in UTC.
  const dayText = $derived(from ? formatDate(from.toISOString()) : day);
  const named = $derived(
    time.trim() && from ? m.analysis_named_time({ day: dayText, time: shownTime, utc: from.toISOString().slice(0, 16).replace('T', ' ') }) : dayText,
  );
  const again = $derived(!isToday && !!from && analyzesAgain(from, current?.furthest_through));
  // Today already says everything so far is dropped; only an earlier date can
  // leave a lagging expert behind without saying so.
  const dropsLagging = $derived(
    !isToday && !!from && leavesBehind(from, current?.analyzed_through, current?.furthest_through),
  );
  const confirmMessage = $derived.by(() => {
    const effect = again
      ? m.analysis_again({ when: named })
      : isToday
        ? m.analysis_from_now()
        : m.analysis_from_date({ when: named });
    return dropsLagging ? `${effect} ${m.analysis_lag_note()}` : effect;
  });

  // A page left open past midnight: a field still on the old today follows it.
  function refreshToday() {
    const now = localDay(new Date());
    if (now === today) return;
    if (day === today && !time.trim()) day = now;
    today = now;
  }

  // The position is read again: the warning is about where analysis stands now.
  async function askToRestart() {
    refreshToday();
    if (from && from.getTime() > Date.now()) {
      toast.error(m.analysis_future());
      return;
    }
    await load();
    if (current?.restartable) confirming = true;
  }

  // Bumped per load: a response for an earlier profile id is dropped.
  let loadGen = 0;

  async function load() {
    const gen = ++loadGen;
    const { data, error } = await adminApi.GET('/api/v1/admin/profiles/{id}/analysis-start', {
      params: { path: { id: profileId } },
    });
    if (gen !== loadGen) return;
    // A failed read keeps the last position, and the button can read it again.
    if (data) current = data;
    loadError = error ? extractError(error, m.analysis_load_failed()) : '';
  }

  $effect(() => {
    void profileId;
    void reloadKey;
    load();
  });

  async function restart() {
    confirming = false;
    if (!from) return;
    saving = true;
    const { data, error } = await adminApi.POST('/api/v1/admin/profiles/{id}/actions/set-analysis-start', {
      params: { path: { id: profileId } },
      body: isToday ? {} : { from: from.toISOString() },
    });
    saving = false;
    if (error) {
      toast.error(m.analysis_restart_failed(), { body: extractError(error) });
      return;
    }
    // The profile may have lost its last expert or workspace since the page was read.
    if (data?.impact?.experts_restarted === 0) toast.info(m.analysis_restarted_none(), m.analysis_nothing());
    else toast.success(m.analysis_restarted());
    time = '';
    await load();
  }
</script>

<section class="card p-5 mb-6">
  <div class="grid gap-4 md:grid-cols-[1fr_minmax(16rem,24rem)] md:items-start">
    <div>
      <h2 class="font-medium text-(--text-primary)">{m.analysis_title()}</h2>
      <p class="text-xs text-(--text-secondary) mt-1 leading-relaxed">
        {m.analysis_help()}
      </p>
      {#if unsaved}
        <p class="text-xs text-(--warning) mt-1.5">{m.analysis_unsaved()}</p>
      {/if}
      <FormError message={loadError} class="mt-1.5" />
      {#if timeIncomplete}
        <p class="text-xs text-(--warning) mt-1.5">{m.analysis_time_invalid()}</p>
      {:else if day && time && !from}
        <p class="text-xs text-(--warning) mt-1.5">{m.analysis_time_missing()}</p>
      {:else if !day}
        <p class="text-xs text-(--warning) mt-1.5">{m.analysis_day_invalid()}</p>
      {/if}
      {#if current}
        <p class="text-xs text-(--text-secondary) mt-1.5">
          {m.analysis_applies_to()}
          <span class="text-(--text-primary)">{[...current.workspaces.map((w) => w.name), ...(isDefault ? [m.analysis_no_workspace_sessions()] : [])].join(', ') || m.analysis_no_workspace()}</span>
        </p>
        <p class="text-xs text-(--text-secondary) mt-1">
          {#if !current.restartable}
            <span class="block mb-1">{m.analysis_nothing()}</span>
          {/if}
          {m.analysis_position()}
          <span class="text-(--text-primary)">{current.analyzed_through ? formatDateTime(current.analyzed_through) : current.furthest_through ? m.analysis_partly_started() : m.analysis_not_started()}</span>
        </p>
      {/if}
    </div>
    <div class="flex items-end gap-2 flex-wrap">
      <div class="flex-1 min-w-40">
        <label for="analysis-start-date" class="block text-sm text-(--text-secondary) mb-1">{m.analysis_from()}</label>
        <!-- svelte-ignore a11y_no_static_element_interactions -->
        <!-- A click on the calendar button focuses nothing in Safari: the press
             refreshes too, before the calendar opens on it. -->
        <div onfocusin={refreshToday} onpointerdowncapture={refreshToday}>
          <DateInput id="analysis-start-date" max={today} bind:value={day} disabled={saving} />
        </div>
      </div>
      <div class="w-44">
        <label for="analysis-start-time" class="block text-sm text-(--text-secondary) mb-1">{m.analysis_time()}</label>
        <TextInput
          id="analysis-start-time"
          bind:value={time}
          placeholder="HH:MM"
          inputmode="numeric"
          maxlength={8}
          disabled={saving}
        />
      </div>
      <button
        type="button"
        onclick={askToRestart}
        disabled={saving || unsaved || current?.restartable === false || !from || day > today || timeIncomplete}
        class="px-3 py-2 border border-(--border) rounded-lg text-sm text-(--text-primary) hover:bg-(--bg-primary) disabled:opacity-50"
      >
        {m.analysis_restart()}
      </button>
    </div>
  </div>
</section>

<ConfirmDialog
  open={confirming}
  title={m.analysis_confirm_title()}
  message={confirmMessage}
  confirmLabel={m.analysis_confirm()}
  onconfirm={restart}
  oncancel={() => (confirming = false)}
/>
