<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  /** Sends one request to a destination, from its audit row. */
  import { adminApi } from '#lib/api-client.js';
  import { consolePlane } from '#lib/browse/planes.js';
  import Modal from '#lib/components/Modal.svelte';
  import ExportSendPanel from './ExportSendPanel.svelte';

  interface Props {
    requestId: string;
    /** The conversation it is a turn of. */
    sessionId: string;
  }

  let { requestId, sessionId }: Props = $props();
  let open = $state(false);
</script>

<button
  type="button"
  class="ml-2 text-(--accent) hover:underline"
  data-testid="export-request"
  onclick={(e) => { e.stopPropagation(); open = true; }}
>{m.export_request_send()}</button>

{#if open && consolePlane.send}
  <Modal open title={m.export_request_title()} onclose={() => (open = false)} maxWidth="max-w-lg">
    <p class="text-sm text-(--text-secondary) mb-4">{m.export_request_help()}</p>
    <ExportSendPanel
      {sessionId}
      what="request"
      offers={(session_id) =>
        adminApi.GET('/api/v1/admin/sessions/{session_id}/export-destinations', {
          params: { path: { session_id }, query: { request_id: requestId } },
        })}
      send={(destination_id) =>
        adminApi.POST('/api/v1/admin/audit/{request_id}/actions/export', {
          params: { path: { request_id: requestId } },
          body: { destination_id },
        })}
    />
  </Modal>
{/if}
