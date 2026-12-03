<script lang="ts">
  // Portal — one session's conversation: the caller's own, or a teammate's in
  // the workspace named by `?workspace_id` where it shares. Ownership is
  // checked server-side (404 otherwise). The Export button shows only where
  // the viewer's profiles allow an export; the API refuses one otherwise.
  import SessionView from '#lib/components/browse/SessionView.svelte';
  import PortalPageGate from '#lib/components/portal/PortalPageGate.svelte';
  import { portalPlane } from '#lib/browse/planes.js';
  import type { PageProps } from './$types';

  let { params, data }: PageProps = $props();
</script>

<PortalPageGate page="sessions">
  <SessionView plane={portalPlane} sessionId={params.id} exportAllowed={data.portalSessionExport} />
</PortalPageGate>
