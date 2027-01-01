<script lang="ts">
  import StoredForm from '#lib/components/forms/StoredForm.svelte';
  import WebSettingsForm from '#lib/components/mcp/WebSettingsForm.svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import type { components } from '#lib/generated/api-types.js';
  import { onMount } from 'svelte';

  type DestinationList = components['schemas']['DestinationList'];

  let read = $state.raw<{ stored: components['schemas']['WebSettingsResponse']; lists: DestinationList[] } | null>(null);
  let loading = $state(true);
  let loadError = $state('');

  async function load() {
    loading = true;
    loadError = '';
    try {
      const [settings, lists] = await Promise.all([
        adminApi.GET('/api/v1/admin/settings/web'),
        fetchAllPages<DestinationList>((offset, limit) =>
          adminApi.GET('/api/v1/admin/destination-lists', { params: { query: { offset, limit } } })),
      ]);
      if (settings.data) read = { stored: settings.data, lists };
      else loadError = extractError(settings.error);
    } catch (e) {
      loadError = extractError(e);
    }
    loading = false;
  }
  onMount(load);
</script>

<section class="max-w-4xl">
  <StoredForm {loading} error={loadError} onretry={load}>
    {#if read}<WebSettingsForm stored={read.stored} lists={read.lists} />{/if}
  </StoredForm>
</section>
