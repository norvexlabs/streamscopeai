<script lang="ts">
  // Console — Sessions: the shared session list and its runs over the whole tenant.
  import SessionsPage from '#lib/components/browse/SessionsPage.svelte';
  import { consolePlane } from '#lib/browse/planes.js';
  import { m } from '#lib/paraglide/messages.js';
</script>

<SessionsPage plane={consolePlane} heading={() => ({ title: m.browse_sessions_title(), subtitle: m.browse_sessions_subtitle() })} />
