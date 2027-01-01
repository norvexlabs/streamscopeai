<script lang="ts">
  /**
   * The keys people hold themselves in the workspaces on a Portal & clients
   * profile. "No personal keys" stops new ones; these keep working until they
   * are revoked, all together. One line, with the list behind it; nothing while
   * there is none.
   */
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { ask } from '#lib/ask.svelte.js';
  import { formatDate, formatKeyLabel, formatTimeAgo } from '#lib/formatters.js';
  import { toast } from '#lib/toast.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import ByokBadge from '#lib/components/ByokBadge.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import { m } from '#lib/paraglide/messages.js';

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
  let revoking = $state(false);
  let loadGen = 0;

  const summary = $derived(
    more ? m.pers_keys_summary_more({ count: keys.length })
    : keys.length === 1 ? m.pers_keys_summary_one()
    : m.pers_keys_summary_other({ count: keys.length }),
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
    loadError = error ? extractError(error) : '';
    keys = data?.items ?? [];
    more = data?.has_more ?? false;
  }

  async function revokeAll() {
    if (revoking) return;
    if (!(await ask({ title: m.pers_keys_confirm_title(), message: m.pers_keys_confirm_body(), confirmLabel: m.pers_keys_revoke_these(), destructive: true }))) return;
    revoking = true;
    const { data, error } = await adminApi.POST(
      '/api/v1/admin/profiles/{id}/client-access/actions/revoke-personal-keys',
      { params: { path: { id: profileId } } },
    );
    revoking = false;
    if (error) {
      toast.error(m.pers_keys_err_revoke(), { body: extractError(error) });
    } else {
      const revoked = data?.impact?.keys_revoked ?? 0;
      toast.success(revoked === 1 ? m.pers_keys_revoked_one() : m.pers_keys_revoked_other({ count: revoked }));
      open = false;
    }
    await load(profileId);
  }
</script>

{#if loadError}
  <ReadFailure title={m.pers_keys_err_load()} error={loadError} onretry={() => void load(profileId)} />
{:else if keys.length > 0}
  <p class="text-xs text-(--text-secondary)" data-testid="personal-keys">
    {summary}
    <button type="button" class="text-(--accent) hover:underline" onclick={() => (open = true)}>{m.pers_keys_review()}</button>
  </p>
{/if}

<Modal {open} title={m.pers_keys_title()} onclose={() => (open = false)} maxWidth="max-w-3xl" autoFocus="close-button">
  <p class="text-sm text-(--text-secondary) mb-3">
    <RichText text={m.pers_keys_intro()} />
  </p>
  <div class="overflow-x-auto">
    <table class="w-full text-sm">
      <thead>
        <tr class="border-b border-(--border) text-left text-xs text-(--text-secondary)">
          <th class="py-2 pr-4 font-medium">{m.pers_keys_person()}</th>
          <th class="py-2 pr-4 font-medium">{m.common_key()}</th>
          <th class="py-2 pr-4 font-medium">{m.common_workspace()}</th>
          <th class="py-2 pr-4 font-medium">{m.pers_keys_made()}</th>
          <th class="py-2 font-medium">{m.common_last_used()}</th>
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
            <td class="py-2 text-(--text-secondary) whitespace-nowrap">{k.last_used_at ? formatTimeAgo(k.last_used_at) : m.common_never()}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
  {#if more}<p class="text-xs text-(--text-secondary) mt-3">{m.pers_keys_first({ count: keys.length })}</p>{/if}
  {#snippet footer()}
    <div class="flex items-center justify-end gap-2">
      <button
        type="button"
        onclick={() => (open = false)}
        class="btn-secondary"
      >{m.common_close()}</button>
      <button
        type="button"
        aria-disabled={revoking}
        onclick={() => void revokeAll()}
        class="px-4 py-2 text-sm rounded-lg bg-(--error) text-(--error-fg) hover:bg-(--error)/85 aria-disabled:opacity-50"
      >{revoking ? m.pers_keys_revoking() : m.pers_keys_revoke_these()}</button>
    </div>
  {/snippet}
</Modal>
