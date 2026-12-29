<script lang="ts">
  import SaveRow from '#lib/components/forms/SaveRow.svelte';
  import StoredForm from '#lib/components/forms/StoredForm.svelte';
  import { useSettingsForm } from '#lib/settingsForm.svelte.js';
  import { onMount } from 'svelte';

  const form = useSettingsForm('script settings', { script_fail_mode: 'open' });

  onMount(form.load);
</script>

{#snippet choice(value: 'open' | 'closed', label: string)}
  <span class="flex items-center gap-2.5 text-sm font-medium text-(--text-primary)">
    <input type="radio" name="script-fail-mode" {value} bind:group={form.value.script_fail_mode} class="accent-(--accent)" />
    {label}
  </span>
{/snippet}

<div class="space-y-4">
  <div>
    <h3 class="text-lg font-semibold text-(--text-primary)">Script Fail Mode</h3>
    <p class="text-xs text-(--text-secondary) mt-0.5">
      What happens when a transform script fails. Applied uniformly to request-phase, streaming response-phase, and non-streaming response-phase scripts.
    </p>
  </div>

  <StoredForm loading={form.loading} error={form.loadError} onretry={form.load}>
    <div class="card p-5">
      <div class="space-y-2" role="radiogroup" aria-label="Script fail mode">
        <label class="block rounded-lg border p-3 {form.value.script_fail_mode === 'open' ? 'border-(--accent)' : 'border-(--border)'}">
          {@render choice('open', 'Open (fail-open)')}
          <span class="block text-xs text-(--text-secondary) mt-1">
            Script failures log a warning, push a <code class="font-mono">:error</code> tag, and continue with unmodified content. Safer default — preserves request flow.
          </span>
        </label>
        <label class="block rounded-lg border p-3 {form.value.script_fail_mode === 'closed' ? 'border-(--accent)' : 'border-(--border)'}">
          {@render choice('closed', 'Closed (fail-closed)')}
          <span class="block text-xs text-(--text-secondary) mt-1">
            Request-phase failures return HTTP 500 to the client. Response-phase failures suppress the affected block and emit an operator notice. Use when scripts enforce security or compliance invariants that must not be bypassed by a script bug.
          </span>
        </label>
      </div>
      <SaveRow draft={form.draft} saving={form.saving} onsave={form.save} />
    </div>
  </StoredForm>
</div>
