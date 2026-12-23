<script lang="ts">
  /** The guardrail's two switches for the whole organisation. Each is saved as it is flipped. */
  import { onMount } from 'svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import StoredForm from '#lib/components/forms/StoredForm.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';

  type Flags = components['schemas']['GuardrailFlags'];

  let flags = $state<Flags | null>(null);
  let loadError = $state('');

  async function load() {
    const { data, error } = await adminApi.GET('/api/v1/admin/settings/guardrail');
    if (data) flags = data;
    loadError = error ? extractError(error) : '';
  }
  onMount(load);

  /** Whether the new value was stored; a refusal is said here. */
  async function set(body: components['schemas']['UpdateGuardrailFlagsRequest']): Promise<boolean> {
    const { data, error } = await adminApi.PATCH('/api/v1/admin/settings/guardrail', { body });
    if (error) {
      toast.error('Failed to save the setting', { body: extractError(error) });
      return false;
    }
    if (data) flags = data;
    toast.success('Setting saved');
    return true;
  }
</script>

<StoredForm loading={flags === null && loadError === ''} error={loadError} onretry={load}>
  <div class="card p-5 space-y-4">
    <h3 class="text-sm font-semibold text-(--text-primary)">For every profile</h3>
    <ToggleSetting
      label="Notify on Detection"
      description="Sends a notification when a check in Observe finds something. What a check in Enforce stops is always notified."
      value={flags?.notify_on_detection ?? false}
      save={(v) => set({ notify_on_detection: v })}
    />
    <ToggleSetting
      label="Spotlight Fetched Content"
      description="Puts marks around what a tool fetched, so that the model can tell it from what a person wrote."
      value={flags?.spotlight ?? true}
      save={(v) => set({ spotlight: v })}
    />
  </div>
</StoredForm>
