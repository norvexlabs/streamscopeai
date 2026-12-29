<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import DashboardScaffold from '#lib/components/dashboard/DashboardScaffold.svelte';
  import MediaModalitySection from '#lib/components/dashboard/MediaModalitySection.svelte';
</script>

<DashboardScaffold
  title={m.dash_media_title()}
  subtitle={m.dash_media_subtitle()}
>
  <MediaModalitySection />
</DashboardScaffold>
