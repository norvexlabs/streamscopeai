<script lang="ts">
  // Portal — the activity explorer over the caller's own requests or, with
  // `?workspace_id`, those of a teammate in a workspace that shares with its
  // members. The server decides whose rows.
  import ActivityBrowser from '#lib/components/browse/ActivityBrowser.svelte';
  import PortalPageGate from '#lib/components/portal/PortalPageGate.svelte';
  import { portalPlane } from '#lib/browse/planes.js';
</script>

<PortalPageGate page="activity">
  <ActivityBrowser plane={portalPlane} />
</PortalPageGate>
