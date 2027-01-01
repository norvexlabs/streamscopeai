<script module lang="ts">
  import type { UserResponse } from '#lib/api-types.js';

  /** A key owner — a human user, a service account, or the built-in agent. */
  export interface KeyOwner extends Pick<UserResponse, 'id' | 'email' | 'display_name' | 'is_active'> {
    owner_kind: 'user' | 'service' | 'agent';
  }
</script>

<script lang="ts">
  // The key inventory: its filters, and one row per owner that opens on the keys.
  import { page } from '$app/state';
  import type { KeyListItem } from '#lib/api-types.js';
  import { ask } from '#lib/ask.svelte.js';
  import type { FilterChip } from '#lib/browse/filterChips.js';
  import FilterBar from '#lib/components/filter/FilterBar.svelte';
  import FilterField from '#lib/components/filter/FilterField.svelte';
  import FilterInput from '#lib/components/FilterInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import UserCard from '#lib/components/UserCard.svelte';
  import { KEY_EXPIRY_WINDOW_DAYS } from '#lib/constants.js';
  import { UrlFilters } from '#lib/hooks.svelte.js';
  import { keyKindLabel } from '#lib/keyScopes.js';
  import { totalTraffic } from '#lib/keyTraffic.js';
  import { m } from '#lib/paraglide/messages.js';
  import { thref } from '#lib/tenant.js';

  interface Props {
    owners: KeyOwner[];
    keys: KeyListItem[];
    /** The first read is under way. */
    loading: boolean;
    /** Why the owners or the keys were not read. */
    error: string;
    onretry: () => void;
    onRename: (id: string, name: string | null) => Promise<void>;
    onKeysChanged: () => void;
    /** Each reports its own failure. */
    onKeyRevoke: (key: KeyListItem) => Promise<void>;
    onKeyRotate: (key: KeyListItem) => Promise<void>;
  }

  let { owners, keys, loading, error, onretry, onRename, onKeysChanged, onKeyRevoke, onKeyRotate }: Props = $props();

  const slug = $derived(page.params.slug ?? '');

  // URL-bound filters — refresh / copy-paste preserves the view, and the
  // Service Accounts tab deep-links here with ?owner=<id>.
  const filters = new UrlFilters(['q', 'status', 'kind', 'owner', 'workspace'] as const);
  filters.arm();

  /** The rows opened or closed by hand; the others follow the filters. */
  let toggled = $state<Partial<Record<string, boolean>>>({});

  // Group keys by owner id
  let keysByOwner = $derived.by(() => {
    const map = new Map<string, KeyListItem[]>();
    for (const key of keys) {
      const uid = key.user_id;
      if (!map.has(uid)) map.set(uid, []);
      map.get(uid)!.push(key);
    }
    return map;
  });

  // Workspace options derived from the key inventory itself.
  let workspaceOptions = $derived.by(() => {
    const map = new Map<string, string>();
    for (const k of keys) {
      if (k.workspace_id && k.workspace_name) map.set(k.workspace_id, k.workspace_name);
    }
    return [...map.entries()].sort((a, b) => a[1].localeCompare(b[1]));
  });

  /** Filters apply PER KEY: a key matches every active key-level criterion or
   *  it is hidden inside its owner group — never "owner matched, show all". */
  function keyMatches(key: KeyListItem, q: string): boolean {
    const status = filters.get('status');
    if (status === 'expiring') {
      if (!key.due_for_renewal) return false;
    } else if (status === 'maker_left') {
      if (!key.maker_left) return false;
    } else if (status === 'active') {
      if (key.status !== 'active' && key.status !== 'expiring') return false;
    } else if ((status === 'expired' || status === 'revoked') && key.status !== status) {
      return false;
    }
    const kind = filters.get('kind');
    if (kind && key.kind !== kind) return false;
    const workspace = filters.get('workspace');
    if (workspace && key.workspace_id !== workspace) return false;
    if (q) {
      const ownerHit =
        key.owner_email?.toLowerCase().includes(q) ||
        key.owner_display_name?.toLowerCase().includes(q);
      const keyHit =
        key.name?.toLowerCase().includes(q) || key.key_prefix?.toLowerCase().includes(q);
      if (!ownerHit && !keyHit) return false;
    }
    return true;
  }

  let visibleKeysByOwner = $derived.by(() => {
    const q = filters.get('q').trim().toLowerCase();
    const map = new Map<string, KeyListItem[]>();
    for (const [uid, ks] of keysByOwner) {
      map.set(uid, ks.filter((k) => keyMatches(k, q)));
    }
    return map;
  });

  /** Whether any KEY-level criterion is active (drives per-key narrowing +
   *  auto-expansion of matching owners). */
  let keyFilterActive = $derived(
    !!(filters.get('status') && filters.get('status') !== 'disabled_owner') ||
      !!filters.get('kind') ||
      !!filters.get('workspace'),
  );

  let filteredOwners = $derived.by(() => {
    const q = filters.get('q').trim().toLowerCase();
    const ownerFilter = filters.get('owner');
    const status = filters.get('status');
    return owners.filter((o) => {
      if (ownerFilter && o.id !== ownerFilter) return false;
      if (status === 'disabled_owner' && o.is_active) return false;
      const visible = visibleKeysByOwner.get(o.id) ?? [];
      if (keyFilterActive && visible.length === 0) return false;
      if (q) {
        const ownerHit = o.email?.toLowerCase().includes(q) || o.display_name?.toLowerCase().includes(q);
        if (!ownerHit && visible.length === 0) return false;
      }
      return true;
    });
  });

  // Auto-expand owners when narrowing per key, or when deep-linked to one owner.
  let autoExpandedIds = $derived.by(() => {
    if (filters.get('owner') || keyFilterActive) return new Set(filteredOwners.map((o) => o.id));
    return new Set<string>();
  });

  function isExpanded(ownerId: string): boolean {
    return toggled[ownerId] ?? autoExpandedIds.has(ownerId);
  }

  /** Keys handed to a card: narrowed when any key-level filter or search is
   *  active, full set otherwise. */
  function cardKeys(ownerId: string): KeyListItem[] {
    const q = filters.get('q').trim();
    if (keyFilterActive || q) return visibleKeysByOwner.get(ownerId) ?? [];
    return keysByOwner.get(ownerId) ?? [];
  }

  // The search and the status stand in the bar.
  type KeyFilter = 'q' | 'status' | 'kind' | 'owner' | 'workspace';
  const chips = $derived.by((): FilterChip[] => {
    const { kind, owner, workspace } = filters.values;
    const of = owners.find((o) => o.id === owner);
    return [
      ...(kind ? [{ keys: ['kind'], label: m.common_type(), text: keyKindLabel(kind) }] : []),
      ...(owner ? [{ keys: ['owner'], label: m.keys_page_owner(), text: of?.display_name || of?.email || owner }] : []),
      ...(workspace ? [{ keys: ['workspace'], label: m.common_workspace(), text: workspaceOptions.find(([id]) => id === workspace)?.[1] ?? workspace }] : []),
    ];
  });

  const keyLabel = (key: KeyListItem) => `${key.key_prefix}...${key.name ? ` (${key.name})` : ''}`;

  async function revoke(key: KeyListItem) {
    if (await ask({
      title: m.keys_page_revoke_title(),
      message: m.keys_page_revoke_body({ key: keyLabel(key) }),
      confirmLabel: m.common_revoke(),
      destructive: true,
    })) await onKeyRevoke(key);
  }

  /** Rotate stops the old key at once, so it asks as Revoke does. */
  async function rotate(key: KeyListItem) {
    if (await ask({
      title: m.svc_acct_rotate_key(),
      message: m.keys_page_rotate_body({ key: keyLabel(key) }),
      confirmLabel: m.svc_acct_rotate(),
      destructive: true,
    })) await onKeyRotate(key);
  }
</script>

<FilterBar active={chips} onremove={(chip) => { for (const k of chip.keys) filters.values[k as KeyFilter] = ''; }} onclear={() => filters.clear()} dirty={!!(filters.values.q || filters.values.status)}>
  <FilterField label={m.browse_filter_search()} class="flex-1 min-w-50">
    <FilterInput bind:value={filters.values.q} placeholder={m.keys_page_search()} />
  </FilterField>
  <FilterField label={m.common_status()} class="min-w-32.5">
    <SelectInput bind:value={filters.values.status}>
      <option value="">{m.keys_page_all_statuses()}</option>
      <option value="active">{m.keys_page_active()}</option>
      <option value="expiring">{m.keys_page_expiring({ days: KEY_EXPIRY_WINDOW_DAYS })}</option>
      <option value="maker_left">{m.keys_page_maker_left()}</option>
      <option value="expired">{m.keys_page_expired()}</option>
      <option value="revoked">{m.keys_page_revoked()}</option>
      <option value="disabled_owner">{m.keys_page_disabled_owners()}</option>
    </SelectInput>
  </FilterField>
  {#snippet more()}
  <FilterField label={m.common_type()} class="min-w-37.5">
    <SelectInput bind:value={filters.values.kind}>
      <option value="">{m.common_all()}</option>
      <option value="sk">{keyKindLabel('sk')} (sk-)</option>
      <option value="vk">{keyKindLabel('vk')} (vk-)</option>
      <option value="ak_admin">{keyKindLabel('ak_admin')} (ak-)</option>
      <option value="ak_portal">{keyKindLabel('ak_portal')} (ak-)</option>
    </SelectInput>
  </FilterField>
  <FilterField label={m.keys_page_owner()} class="min-w-42.5">
    <SelectInput bind:value={filters.values.owner}>
      <option value="">{m.common_all()}</option>
      {#each owners as o (o.id)}
        <option value={o.id}>{o.display_name || o.email}</option>
      {/each}
    </SelectInput>
  </FilterField>
  <FilterField label={m.common_workspace()} class="min-w-37.5">
    <SelectInput bind:value={filters.values.workspace}>
      <option value="">{m.common_all()}</option>
      {#each workspaceOptions as [id, name] (id)}
        <option value={id}>{name}</option>
      {/each}
    </SelectInput>
  </FilterField>
  {/snippet}
</FilterBar>

{#snippet firstSteps()}
  <p class="text-sm text-(--text-secondary)">
    <RichText
      text={m.keys_page_none_next()}
      links={{ accounts: thref(slug, '/auth?tab=accounts'), service: thref(slug, '/auth?tab=service-accounts') }}
    />
  </p>
{/snippet}

<ListCard
  label={m.keys_page_owner()}
  {loading}
  {error}
  errorTitle={m.keys_page_load_failed()}
  {onretry}
  empty={filteredOwners.length === 0}
  emptyTitle={owners.length === 0 ? m.keys_page_none() : m.keys_page_no_match()}
  emptyAction={owners.length === 0 ? firstSteps : undefined}
>
  {#each filteredOwners as owner (owner.id)}
    <UserCard
      user={owner}
      ownerKind={owner.owner_kind}
      userKeys={cardKeys(owner.id)}
      usage={totalTraffic(keysByOwner.get(owner.id) ?? [])}
      expanded={isExpanded(owner.id)}
      onToggleExpand={() => (toggled[owner.id] = !isExpanded(owner.id))}
      {onRename}
      {onKeysChanged}
      onKeyRevoke={(key) => void revoke(key)}
      onKeyRotate={(key) => void rotate(key)}
    />
  {/each}
</ListCard>
