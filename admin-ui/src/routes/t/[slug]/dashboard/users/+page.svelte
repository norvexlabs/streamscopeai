<script lang="ts">
  import { adminApi } from '#lib/api-client.js';
  import type { UsersKeysDashboardResponse } from '#lib/api-types.js';
  import { consoleScope, currentWorkspaceQuery, currentPeriodQuery } from '#lib/scope.svelte.js';
  import { usePeriodicLoad } from '#lib/hooks.svelte.js';
  import { LatestRead, readFailure } from '#lib/latestRead.js';
  import DashboardScaffold from '#lib/components/dashboard/DashboardScaffold.svelte';
  import UsersDashboard from '#lib/components/UsersDashboard.svelte';

  let data = $state<UsersKeysDashboardResponse | null>(null);
  let loading = $state(true);

  // Only the latest read lands: a refresh read before a revoke must not list
  // the revoked key again after the revoke's own re-read.
  const reads = new LatestRead();
  let error = $state('');
  async function loadDashboard() {
    loading = true;
    const query = { ...currentPeriodQuery(), ...currentWorkspaceQuery() };
    const settled = reads.begin(query);
    const res = await adminApi.GET('/api/v1/admin/analytics/users-keys', { params: { query } });
    const read = settled();
    if (!read) return;
    data = read.settle(res.data, data, null);
    error = readFailure([res], read.kept);
    loading = false;
  }

  async function revokeDormantKey(keyId: string) {
    const { error } = await adminApi.POST('/api/v1/admin/keys/{id}/actions/revoke', {
      params: { path: { id: keyId } },
    });
    if (!error) await loadDashboard();
  }

  usePeriodicLoad(loadDashboard);
</script>

<DashboardScaffold {error} title="Users" subtitle="Who spends the most, and which keys are idle or about to expire">
  <UsersDashboard {data} {loading} periodDays={consoleScope.periodDays} onRevokeDormantKey={revokeDormantKey} />
</DashboardScaffold>
