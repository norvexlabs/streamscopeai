<script lang="ts" module>
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';

  /** The two areas with a default decision model of their own. */
  export type Area = 'guardrail' | 'experts';

  /** Stores the default of `area`. Answers why it was refused, or `''`. */
  export async function storeDefault(area: Area, model: string): Promise<string> {
    const { error } =
      area === 'guardrail'
        ? await adminApi.PATCH('/api/v1/admin/settings/guardrail', { body: { default_decision_model: model } })
        : await adminApi.PATCH('/api/v1/admin/experts/settings', { body: { default_decision_model: model } });
    return error ? extractError(error) : '';
  }
</script>

<script lang="ts">
  /**
   * Offers the decision model chosen on this page to the other area that has none, so
   * that one choice is enough. `use` says whether the save stores it there too. A
   * default that could not be read is not offered.
   */
  import { onMount } from 'svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import { offersToOther } from '#lib/firstAccess.js';
  import { m } from '#lib/paraglide/messages.js';

  interface Props {
    /** The other area. */
    area: Area;
    stored: string;
    chosen: string;
    use: boolean;
    disabled?: boolean;
  }
  let { area, stored, chosen, use = $bindable(), disabled = false }: Props = $props();

  let other = $state<string | null>(null);
  let ticked = $state(true);
  const offered = $derived(offersToOther(stored, chosen, other));

  $effect(() => {
    use = offered && ticked;
  });

  onMount(async () => {
    const { data } =
      area === 'guardrail' ? await adminApi.GET('/api/v1/admin/settings/guardrail') : await adminApi.GET('/api/v1/admin/experts/settings');
    if (data) other = data.default_decision_model ?? '';
  });
</script>

{#if offered}
  <div class="mt-4" data-testid="other-area-default">
    <ToggleSetting
      label={area === 'guardrail' ? m.decision_also_guardrail() : m.decision_also_experts()}
      description={m.decision_also_help()}
      bind:value={ticked}
      {disabled}
    />
  </div>
{/if}
