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
  import FormError from '#lib/components/forms/FormError.svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import { formatTimeAgo } from '#lib/formatters.js';
  import { Pagination as PaginationState } from '#lib/hooks.svelte.js';
  import Pagination from '#lib/components/Pagination.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import FilterField from '#lib/components/filter/FilterField.svelte';
  import Spinner from '#lib/components/Spinner.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import { m } from '#lib/paraglide/messages.js';

  type CliSessionRow = components['schemas']['CliSessionRow'];
  type StatusFilter = components['schemas']['TokenStatusFilter'];

  let { activate = true }: { activate?: boolean } = $props();

  const pager = new PaginationState({ limit: 50 });

  let rows = $state<CliSessionRow[]>([]);
  let loading = $state(false);
  let error = $state('');
  let status = $state<StatusFilter>('active');
  let pendingRevoke = $state<CliSessionRow | null>(null);
  let revokeKeys = $state(true);

  function askRevoke(session: CliSessionRow) {
    revokeKeys = true;
    pendingRevoke = session;
  }

  async function load() {
    loading = true;
    error = '';
    const { data, error: err } = await adminApi.GET('/api/v1/admin/cli/sessions', {
      params: { query: { limit: pager.limit, offset: pager.offset, status } },
    });
    if (err) {
      error = extractError(err);
      rows = [];
    } else {
      rows = pager.absorbOffset(data);
    }
    loading = false;
  }

  $effect(() => {
    if (!activate) return;
    void status;
    // A filter change must land on page 1 — keeping a page-3 offset across it
    // renders an empty page that reads as "no sessions of this kind".
    pager.reset();
    void load();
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

  /** Lifecycle of one row, as a dot colour plus the phrase next to it. */
  function lifecycle(s: CliSessionRow): { kind: 'active' | 'revoked' | 'expired'; label: string } {
    if (s.revoked_at) return { kind: 'revoked', label: m.cli_sess_revoked() };
    const left = new Date(s.expires_at).getTime() - Date.now();
    if (left <= 0) return { kind: 'expired', label: m.cli_sess_expired() };
    const hours = left / 3_600_000;
    if (hours >= 24) return { kind: 'active', label: m.portal_keys_status_days_left({ days: Math.round(hours / 24) }) };
    if (hours >= 1) return { kind: 'active', label: m.cli_sess_hours_left({ count: Math.round(hours) }) };
    return { kind: 'active', label: m.cli_sess_minutes_left({ count: Math.round(left / 60_000) }) };
  }

  const DOT: Record<'active' | 'revoked' | 'expired', string> = {
    active: 'bg-(--success)',
    revoked: 'bg-(--error)',
    expired: 'bg-(--text-secondary)',
  };
</script>

<div class="space-y-4">
  <div class="card p-4">
    <div class="flex flex-wrap gap-3 items-end justify-between">
      <p class="text-sm text-(--text-secondary) max-w-2xl">
        <RichText text={m.cli_sess_intro()} codeClass="font-mono text-(--text-primary)" />
      </p>
      <FilterField label={m.common_status()} class="min-w-35">
        <SelectInput bind:value={status}>
          <option value="active">{m.cli_sess_filter_active()}</option>
          <option value="revoked">{m.cli_sess_filter_revoked()}</option>
          <option value="expired">{m.cli_sess_filter_expired()}</option>
          <option value="all">{m.cli_sess_filter_all()}</option>
        </SelectInput>
      </FilterField>
    </div>
  </div>

  <FormError message={error} />

  <div class="card overflow-hidden">
    {#if loading && rows.length === 0}
      <div class="px-5 py-12 flex justify-center"><Spinner /></div>
    {:else if rows.length === 0}
      <EmptyState
        title={m.cli_sess_empty()}
        body={m.cli_sess_empty_body()}
      />
    {:else}
      <div class="overflow-x-auto">
        <table class="w-full text-sm">
          <thead>
            <tr class="border-b border-(--border) bg-(--bg-primary)">
              <th class="px-5 py-3 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.cli_sess_device()}</th>
              <th class="px-5 py-3 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.common_user()}</th>
              <th class="px-5 py-3 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.cli_sess_signed_in()}</th>
              <th class="px-5 py-3 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.cli_sess_last_active()}</th>
              <th class="px-5 py-3 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium" title={m.cli_sess_keys_help()}>{m.common_keys()}</th>
              <th class="px-5 py-3 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.common_status()}</th>
              <th class="px-5 py-3 text-right text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.common_actions()}</th>
            </tr>
          </thead>
          <tbody>
            {#each rows as session (session.id)}
              {const lc = $derived(lifecycle(session))}
              <tr class="border-b border-(--border) hover:bg-(--bg-elevated)">
                <td class="px-5 py-2.5 text-(--text-primary)">
                  {session.device_name ?? m.cli_sess_unnamed()}
                  <span class="ml-2 font-mono text-xs text-(--text-secondary)">{session.id.slice(0, 8)}…</span>
                </td>
                <td class="px-5 py-2.5 text-xs">{session.user_display_name ?? session.user_email}</td>
                <td class="px-5 py-2.5 text-xs text-(--text-secondary)">{formatTimeAgo(session.signed_in_at)}</td>
                <td
                  class="px-5 py-2.5 text-xs text-(--text-secondary)"
                  title={session.last_used_at
                    ? m.cli_sess_last_active_help()
                    : m.cli_sess_no_activity()}
                >{session.last_used_at ? formatTimeAgo(session.last_used_at) : '—'}</td>
                <td class="px-5 py-2.5 text-xs text-(--text-secondary)">{session.live_keys}</td>
                <td class="px-5 py-2.5">
                  <span class="inline-flex items-center gap-1.5 text-xs text-(--text-secondary)">
                    <span class="w-1.5 h-1.5 rounded-full {DOT[lc.kind]}"></span>
                    {lc.label}
                  </span>
                </td>
                <td class="px-5 py-2.5 text-right">
                  {#if !session.revoked_at || session.live_keys > 0}
                    <button
                      onclick={() => askRevoke(session)}
                      class="text-xs text-(--error) hover:bg-(--error-bg) px-1.5 rounded-sm"
                    >{m.common_revoke()}</button>
                  {/if}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
      <Pagination state={pager} onchange={load} itemsShown={rows.length} />
    {/if}
  </div>
</div>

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
