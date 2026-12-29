<script lang="ts">
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { m } from '#lib/paraglide/messages.js';
  import { toast } from '#lib/toast.svelte.js';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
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

  let revoking = $state<{ id: string; name: string } | null>(null);
  async function revokeDormantKey() {
    if (!revoking) return;
    const { id } = revoking;
    revoking = null;
    const { error } = await adminApi.POST('/api/v1/admin/keys/{id}/actions/revoke', {
      params: { path: { id } },
    });
    if (error) toast.error(extractError(error, m.dash_users_revoke_failed()));
    else await loadDashboard();
  }

  usePeriodicLoad(loadDashboard);
</script>

<DashboardScaffold {error} title={m.common_users()} subtitle={m.dash_users_subtitle()}>
  <UsersDashboard {data} {loading} periodDays={consoleScope.periodDays} onRevokeDormantKey={(id, name) => (revoking = { id, name })} />
</DashboardScaffold>

<ConfirmDialog
  open={revoking !== null}
  title={m.dash_users_revoke_title()}
  message={m.dash_users_revoke_body({ key: revoking?.name ?? '' })}
  confirmLabel={m.common_revoke()}
  destructive
  onconfirm={revokeDormantKey}
  oncancel={() => (revoking = null)}
/>
