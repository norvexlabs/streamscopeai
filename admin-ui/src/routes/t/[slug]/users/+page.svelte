<script lang="ts">
  // Keys — THE key management surface: every key in the tenant (user gateway
  // keys, service-account gateway + automation keys, the agent's key) in one
  // filterable inventory grouped by owner. Account lifecycle lives elsewhere
  // (humans + service accounts: Auth page); this page manages keys.
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import type { UserResponse, KeyListItem } from '#lib/api-types.js';
  import { CONFIG_USAGE_WINDOW_DAYS } from '#lib/constants.js';
  import Page from '#lib/components/page/Page.svelte';
  import UsersManagement, { type KeyOwner } from '#lib/components/UsersManagement.svelte';
  import RevealKeyModal from '#lib/components/RevealKeyModal.svelte';
  import type { components } from '#lib/generated/api-types.js';
  import { mintedKeySnippet } from '#lib/keySnippets.js';
  import { usePeriodicLoad } from '#lib/hooks.svelte.js';
  import { toast } from '#lib/toast.svelte.js';
  import { formatNumber } from '#lib/formatters.js';
  import { m } from '#lib/paraglide/messages.js';

  type ServiceAccount = components['schemas']['ServiceAccountListItem'];

  let owners = $state<KeyOwner[]>([]);
  let keys = $state<KeyListItem[]>([]);
  let loading = $state(true);
  let loadError = $state('');

  async function fetchOwners(): Promise<KeyOwner[]> {
    const [humans, saItems] = await Promise.all([
      fetchAllPages<UserResponse>((offset, limit) =>
        adminApi.GET('/api/v1/admin/users', { params: { query: { offset, limit, kind: 'human' } } })),
      fetchAllPages<ServiceAccount>((offset, limit) =>
        adminApi.GET('/api/v1/admin/service-accounts', { params: { query: { offset, limit } } })),
    ]);
    const sas = saItems.map((sa): KeyOwner => ({ ...sa, owner_kind: sa.builtin_kind ? 'agent' : 'service' }));
    const humanOwners = humans.map((u): KeyOwner => ({ ...u, owner_kind: 'user' }));
    return [...humanOwners, ...sas].sort((a, b) => a.email.localeCompare(b.email));
  }

  // A management page: the usage it shows is of a fixed recent window, not of
  // the dashboard header's period.
  async function fetchAllKeys(): Promise<KeyListItem[]> {
    return fetchAllPages<KeyListItem>((offset, limit) =>
      adminApi.GET('/api/v1/admin/keys', { params: { query: { offset, limit, plane: 'all', usage_days: CONFIG_USAGE_WINDOW_DAYS } } }));
  }

  // Only the latest read lands: a refresh read before a save must not put the
  // old state back after the save's own re-read.
  let keysGen = 0;
  let ownersGen = 0;
  async function reloadOwners() {
    const gen = ++ownersGen;
    const o = await fetchOwners();
    if (gen === ownersGen) owners = o;
  }
  async function reloadKeys() {
    const gen = ++keysGen;
    const k = await fetchAllKeys();
    if (gen === keysGen) keys = k;
  }

  let loads = 0;
  async function loadAll() {
    const load = ++loads;
    try {
      await Promise.all([reloadOwners(), reloadKeys()]);
      if (load !== loads) return;
      loadError = '';
    } catch (e: unknown) {
      if (load !== loads) return;
      // Rows on screen stay; with none, the list says why it has nothing to show.
      if (loading || loadError) loadError = extractError(e);
      else toast.error(m.keys_page_load_failed(), { body: extractError(e) });
    }
    loading = false;
  }

  /** After a change was stored. A failure here is of the read, not of the change. */
  async function reread(read: () => Promise<void>) {
    try {
      await read();
    } catch (e: unknown) {
      toast.error(m.keys_page_load_failed(), { body: extractError(e) });
    }
  }

  async function renameOwner(id: string, name: string | null) {
    const { error } = await adminApi.PATCH('/api/v1/admin/users/{id}', { params: { path: { id } }, body: { display_name: name } });
    if (error) throw new Error(extractError(error, m.user_card_err_name()));
    await reread(reloadOwners);
  }

  async function handleKeyRevoke(key: KeyListItem) {
    const { error: err } = await adminApi.POST('/api/v1/admin/keys/{id}/actions/revoke', { params: { path: { id: key.id } } });
    if (err) toast.error(m.portal_keys_err_revoke(), { body: extractError(err) });
    else toast.success(m.portal_keys_toast_revoked());
    await reread(reloadKeys);
  }

  // Rotate a service-account key: ONE transactional server action mints the
  // same-shape replacement (lifetime restarted from now) and revokes the old —
  // a mid-way failure can never leave the old credential dangling.
  let rotated = $state<{
    key: string;
    plane: string;
    proxyBaseUrl: string | null;
    apiBaseUrl: string | null;
    workspaceId: string | null;
  } | null>(null);
  const rotatedSnippet = $derived(
    rotated
      ? mintedKeySnippet(rotated.plane, rotated.key, {
          proxyBaseUrl: rotated.proxyBaseUrl,
          apiBaseUrl: rotated.apiBaseUrl,
          workspaceId: rotated.workspaceId,
        })
      : '',
  );

  async function handleKeyRotate(key: KeyListItem) {
    const { data, error: err } = await adminApi.POST(
      '/api/v1/admin/service-accounts/{id}/keys/{key_id}/actions/rotate',
      { params: { path: { id: key.user_id, key_id: key.id } } },
    );
    if (err) { toast.error(m.keys_page_err_rotate(), { body: extractError(err) }); return; }
    if (data) {
      rotated = {
        key: data.key,
        plane: data.plane,
        proxyBaseUrl: data.proxy_base_url ?? null,
        apiBaseUrl: data.api_base_url ?? null,
        workspaceId: key.workspace_id ?? null,
      };
      await reread(reloadKeys);
    }
  }

  usePeriodicLoad(loadAll);
</script>

<Page
  title={m.common_keys()}
  subtitle={loading || loadError ? undefined : m.keys_page_subtitle({ owners: formatNumber(owners.length), keys: formatNumber(keys.length) })}
>
  <UsersManagement
    {owners}
    {keys}
    {loading}
    error={loadError}
    onretry={() => void loadAll()}
    onRename={renameOwner}
    onKeysChanged={() => void reread(reloadKeys)}
    onKeyRevoke={handleKeyRevoke}
    onKeyRotate={handleKeyRotate}
  />
</Page>

<RevealKeyModal
  open={!!rotated}
  keyValue={rotated?.key ?? null}
  snippet={rotatedSnippet}
  title={m.keys_page_rotated()}
  onclose={() => (rotated = null)}
/>
