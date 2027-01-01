<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import DashboardScaffold from '#lib/components/dashboard/DashboardScaffold.svelte';
  import McpDashboardView from '#lib/components/mcp/DashboardView.svelte';
</script>

<DashboardScaffold title="MCP" subtitle={m.dash_mcp_subtitle()}>
  <McpDashboardView />
</DashboardScaffold>
