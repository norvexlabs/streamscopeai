<script lang="ts">
  // Portal — one request: the caller's own, or a teammate's in the workspace
  // named by `?workspace_id` where it shares; the server decides. Its content is
  // a conversation's, so it goes with the Sessions page too.
  import RequestView from '#lib/components/browse/RequestView.svelte';
  import PortalPageGate from '#lib/components/portal/PortalPageGate.svelte';
  import { portalPlane } from '#lib/browse/planes.js';
  import type { PageProps } from './$types';

  let { params }: PageProps = $props();
</script>

<PortalPageGate page="requests">
  <PortalPageGate page="sessions">
    <RequestView plane={portalPlane} requestId={params.id} />
  </PortalPageGate>
</PortalPageGate>
