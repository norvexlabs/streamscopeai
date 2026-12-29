<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  import SaveRow from '#lib/components/forms/SaveRow.svelte';
  import StoredForm from '#lib/components/forms/StoredForm.svelte';
  import { useSettingsForm } from '#lib/settingsForm.svelte.js';
  import { onMount } from 'svelte';

  const form = useSettingsForm(m.settings_script_name(), { script_fail_mode: 'open' });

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
    <h3 class="text-lg font-semibold text-(--text-primary)">{m.settings_script_title()}</h3>
    <p class="text-xs text-(--text-secondary) mt-0.5">
      {m.settings_script_intro()}
    </p>
  </div>

  <StoredForm loading={form.loading} error={form.loadError} onretry={form.load}>
    <div class="card p-5">
      <div class="space-y-2" role="radiogroup" aria-label={m.settings_script_aria()}>
        <label class="block rounded-lg border p-3 {form.value.script_fail_mode === 'open' ? 'border-(--accent)' : 'border-(--border)'}">
          {@render choice('open', m.settings_script_open())}
          <span class="block text-xs text-(--text-secondary) mt-1">
            <RichText text={m.settings_script_open_help()} />
          </span>
        </label>
        <label class="block rounded-lg border p-3 {form.value.script_fail_mode === 'closed' ? 'border-(--accent)' : 'border-(--border)'}">
          {@render choice('closed', m.settings_script_closed())}
          <span class="block text-xs text-(--text-secondary) mt-1">
            {m.settings_script_closed_help()}
          </span>
        </label>
      </div>
      <SaveRow draft={form.draft} saving={form.saving} onsave={form.save} />
    </div>
  </StoredForm>
</div>
