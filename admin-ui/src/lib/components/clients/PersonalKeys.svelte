<script lang="ts">
  /**
   * The keys people hold themselves in the workspaces on a Portal & clients
   * profile. "No personal keys" stops new ones; these keep working until they
   * are revoked, all together. One line, with the list behind it; nothing while
   * there is none.
   */
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { formatDate, formatKeyLabel, formatTimeAgo } from '#lib/formatters.js';
  import { toast } from '#lib/toast.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import ByokBadge from '#lib/components/ByokBadge.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import Modal from '#lib/components/Modal.svelte';

  type PersonalKey = components['schemas']['PersonalKey'];
  interface Props {
    profileId: string;
    /** Read again when this changes. */
    version?: unknown;
  }
  let { profileId, version }: Props = $props();

  let keys = $state<PersonalKey[]>([]);
  let more = $state(false);
  let loadError = $state('');
  let open = $state(false);
  let confirming = $state(false);
  let revoking = $state(false);
  let loadGen = 0;

  const count = $derived(more ? `More than ${keys.length}` : String(keys.length));
  const summary = $derived(
    keys.length === 1 ? '1 key made before still works.' : `${count} keys made before still work.`,
  );

  $effect(() => {
    void version;
    void load(profileId);
  });

  async function load(id: string) {
    const gen = ++loadGen;
    const { data, error } = await adminApi.GET('/api/v1/admin/profiles/{id}/client-access/personal-keys', {
      params: { path: { id }, query: { limit: 200 } },
    });
    if (gen !== loadGen) return;
    loadError = error ? extractError(error, 'Failed to load the personal keys') : '';
    keys = data?.items ?? [];
    more = data?.has_more ?? false;
  }

  async function revokeAll() {
    confirming = false;
    revoking = true;
    const { data, error } = await adminApi.POST(
      '/api/v1/admin/profiles/{id}/client-access/actions/revoke-personal-keys',
      { params: { path: { id: profileId } } },
    );
    revoking = false;
    if (error) {
      toast.error('Failed to revoke the keys', { body: extractError(error) });
    } else {
      const revoked = data?.impact?.keys_revoked ?? 0;
      toast.success(revoked === 1 ? '1 key revoked' : `${revoked} keys revoked`);
      open = false;
    }
    await load(profileId);
  }
</script>

{#if loadError}
  <p class="text-xs text-(--text-secondary)">
    {loadError}
    <button type="button" class="text-(--accent) hover:underline" onclick={() => void load(profileId)}>Retry</button>
  </p>
{:else if keys.length > 0}
  <p class="text-xs text-(--text-secondary)" data-testid="personal-keys">
    {summary}
    <button type="button" class="text-(--accent) hover:underline" onclick={() => (open = true)}>Review and revoke</button>
  </p>
{/if}

<Modal {open} title="Personal API keys" onclose={() => (open = false)} maxWidth="max-w-3xl" autoFocus="close-button">
  <p class="text-sm text-(--text-secondary) mb-3">
    The keys people hold themselves, in every workspace on this profile. A BYOK key works anywhere. The others work only
    inside <code>ssai run</code>. A key an old <code>ssai</code> made can be here too: <code>ssai sync</code> replaces it.
  </p>
  <div class="overflow-x-auto">
    <table class="w-full text-sm">
      <thead>
        <tr class="border-b border-(--border) text-left text-xs text-(--text-secondary) uppercase tracking-wider">
          <th class="py-2 pr-4">Person</th>
          <th class="py-2 pr-4">Key</th>
          <th class="py-2 pr-4">Workspace</th>
          <th class="py-2 pr-4">Made</th>
          <th class="py-2">Last used</th>
        </tr>
      </thead>
      <tbody>
        {#each keys as k (k.id)}
          <tr class="border-b border-(--border) last:border-0" data-testid="personal-key">
            <td class="py-2 pr-4 text-(--text-primary)">{k.email}</td>
            <td class="py-2 pr-4 text-(--text-secondary)">
              {formatKeyLabel(k.name ?? null, k.key_prefix)}
              {#if k.forward_auth}<ByokBadge />{/if}
            </td>
            <td class="py-2 pr-4 text-(--text-secondary)">{k.workspace_name}</td>
            <td class="py-2 pr-4 text-(--text-secondary) whitespace-nowrap">{formatDate(k.created_at)}</td>
            <td class="py-2 text-(--text-secondary) whitespace-nowrap">{k.last_used_at ? formatTimeAgo(k.last_used_at) : 'Never'}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
  {#if more}<p class="text-xs text-(--text-secondary) mt-3">The first {keys.length} are shown. Revoking takes them all.</p>{/if}
  {#snippet footer()}
    <div class="flex items-center justify-end gap-2">
      <button
        type="button"
        onclick={() => (open = false)}
        class="px-4 py-2 text-sm border border-(--border) rounded-lg hover:bg-(--bg-elevated) transition-colors"
      >Close</button>
      <button
        type="button"
        aria-disabled={revoking}
        onclick={() => { if (!revoking) confirming = true; }}
        class="px-4 py-2 text-sm rounded-lg bg-(--error) text-(--error-fg) hover:bg-(--error)/85 aria-disabled:opacity-50"
      >{revoking ? 'Revoking…' : 'Revoke these keys'}</button>
    </div>
  {/snippet}
</Modal>

<ConfirmDialog
  open={confirming}
  title="Revoke the personal keys"
  message="Every key in this list stops working at once, in every workspace on this profile. A tool that uses one stops until its owner runs `ssai provision`. This cannot be undone."
  confirmLabel="Revoke these keys"
  destructive
  onconfirm={() => void revokeAll()}
  oncancel={() => (confirming = false)}
/>
