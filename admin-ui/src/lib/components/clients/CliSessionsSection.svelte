<script lang="ts">
  /**
   * CLI device sessions — one row per `ssai login`, i.e. per machine
   * holding a provisioning credential. Revoking one row kills that device
   * alone; the alternative lever is disabling the whole user account.
   *
   * These live in the same table as MCP-issued tokens but are deliberately
   * absent from the MCP tokens view, which renders a virtual server and an
   * audience a CLI login does not have.
   */
  import { untrack } from 'svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import { formatTimeAgo } from '#lib/formatters.js';
  import type { IconName, Tone } from '#lib/icons.js';
  import { LatestRead } from '#lib/latestRead.js';
  import { Pagination as PaginationState } from '#lib/hooks.svelte.js';
  import Pagination from '#lib/components/Pagination.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import FilterBar from '#lib/components/filter/FilterBar.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import FilterField from '#lib/components/filter/FilterField.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import { m } from '#lib/paraglide/messages.js';

  type CliSessionRow = components['schemas']['CliSessionRow'];
  type StatusFilter = components['schemas']['TokenStatusFilter'];

  let { activate = true }: { activate?: boolean } = $props();

  const pager = new PaginationState({ limit: 50 });

  let rows = $state<CliSessionRow[]>([]);
  let loading = $state(true);
  let error = $state('');
  let status = $state<StatusFilter>('active');
  let pendingRevoke = $state<CliSessionRow | null>(null);
  let revokeKeys = $state(true);

  function askRevoke(session: CliSessionRow) {
    revokeKeys = true;
    pendingRevoke = session;
  }

  const reads = new LatestRead();
  async function load() {
    const landed = reads.begin(null);
    const { data, error: err } = await adminApi.GET('/api/v1/admin/cli/sessions', {
      params: { query: { limit: pager.limit, offset: pager.offset, status } },
    });
    if (!landed()) return;
    loading = false;
    error = err ? extractError(err) : '';
    if (data) rows = pager.absorbOffset(data);
  }

  // Only the filter starts the list again: a page chosen in the pager is read by
  // the pager's own `onchange`.
  $effect(() => {
    if (!activate) return;
    void status;
    untrack(() => {
      rows = [];
      loading = true;
      pager.reset();
      void load();
    });
  });

  async function confirmRevoke() {
    const session = pendingRevoke;
    if (!session) return;
    pendingRevoke = null;
    const { error: err } = await adminApi.POST(
      '/api/v1/admin/cli/sessions/{id}/actions/revoke',
      { params: { path: { id: session.id }, query: { keep_keys: !revokeKeys } } },
    );
    if (err) {
      toast.error(m.cli_sess_err_revoke(), {
        body: extractError(err),
        code: extractErrorCode(err) ?? undefined,
      });
      return;
    }
    toast.success(m.cli_sess_revoked_toast());
    void load();
  }

  const CHIP: Record<'active' | 'revoked' | 'expired', { icon: IconName; tone: Tone }> = {
    active: { icon: 'checkCircle', tone: 'success' },
    revoked: { icon: 'blocked', tone: 'error' },
    expired: { icon: 'clock', tone: 'neutral' },
  };
  /** Where a sign-in is in its life. */
  function lifecycle(s: CliSessionRow): { kind: 'active' | 'revoked' | 'expired'; label: string } {
    if (s.revoked_at) return { kind: 'revoked', label: m.cli_sess_filter_revoked() };
    const left = new Date(s.expires_at).getTime() - Date.now();
    if (left <= 0) return { kind: 'expired', label: m.cli_sess_filter_expired() };
    const hours = left / 3_600_000;
    if (hours >= 24) return { kind: 'active', label: m.portal_keys_status_days_left({ days: Math.round(hours / 24) }) };
    if (hours >= 1) return { kind: 'active', label: m.cli_sess_hours_left({ count: Math.round(hours) }) };
    return { kind: 'active', label: m.cli_sess_minutes_left({ count: Math.round(left / 60_000) }) };
  }
</script>

<p class="mb-3 max-w-3xl text-sm text-(--text-secondary)"><RichText text={m.cli_sess_intro()} /></p>

<FilterBar class="mb-3">
  <FilterField label={m.common_status()} class="min-w-36">
    <SelectInput bind:value={status}>
      <option value="active">{m.cli_sess_filter_active()}</option>
      <option value="revoked">{m.cli_sess_filter_revoked()}</option>
      <option value="expired">{m.cli_sess_filter_expired()}</option>
      <option value="all">{m.cli_sess_filter_all()}</option>
    </SelectInput>
  </FilterField>
</FilterBar>

<ListCard
  {loading}
  {error}
  errorTitle={m.cli_sess_err_load()}
  onretry={() => void load()}
  empty={rows.length === 0}
  emptyTitle={m.cli_sess_empty()}
  emptyBody={m.cli_sess_empty_body()}
>
  {#each rows as session (session.id)}
    {const lc = $derived(lifecycle(session))}
    <ListRow
      testid="cli-session-row"
      name={session.device_name ?? m.cli_sess_unnamed()}
      code={session.id.slice(0, 8)}
      codeTitle={session.id}
      description={session.user_display_name ? `${session.user_display_name} · ${session.user_email}` : session.user_email}
    >
      {#snippet badges()}
        <StatusChip label={lc.label} icon={CHIP[lc.kind].icon} tone={CHIP[lc.kind].tone} status={lc.kind} />
      {/snippet}
      {#snippet figures()}
        <span>{m.cli_sess_signed_in()} {formatTimeAgo(session.signed_in_at)}</span>
        <span title={session.last_used_at ? m.cli_sess_last_active_help() : m.cli_sess_no_activity()}>{m.cli_sess_last_active()} {formatTimeAgo(session.last_used_at)}</span>
        <span title={m.cli_sess_keys_help()}>{m.common_keys()} {session.live_keys}</span>
      {/snippet}
      {#snippet actions()}
        {#if !session.revoked_at || session.live_keys > 0}
          <button type="button" onclick={() => askRevoke(session)} class="text-xs text-(--error-text) hover:underline">{m.common_revoke()}</button>
        {/if}
      {/snippet}
    </ListRow>
  {/each}
</ListCard>
{#if !error}<Pagination state={pager} onchange={load} itemsShown={rows.length} />{/if}

<ConfirmDialog
  open={pendingRevoke !== null}
  title={m.cli_sess_revoke_title()}
  message={pendingRevoke
    ? m.cli_sess_revoke_body({ device: pendingRevoke.device_name ?? m.cli_sess_this_device(), user: pendingRevoke.user_email })
    : ''}
  option={pendingRevoke && pendingRevoke.live_keys > 0
    ? pendingRevoke.live_keys === 1 ? m.cli_sess_revoke_keys_one() : m.cli_sess_revoke_keys_other({ count: pendingRevoke.live_keys })
    : undefined}
  bind:optionChecked={revokeKeys}
  confirmLabel={m.common_revoke()}
  destructive
  onconfirm={confirmRevoke}
  oncancel={() => (pendingRevoke = null)}
/>
