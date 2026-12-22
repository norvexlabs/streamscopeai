<script lang="ts">
  // Console — the activity explorer, opened from a session or a request.
  import ActivityBrowser from '#lib/components/browse/ActivityBrowser.svelte';
  import { consolePlane } from '#lib/browse/planes.js';
</script>

<ActivityBrowser plane={consolePlane} />
