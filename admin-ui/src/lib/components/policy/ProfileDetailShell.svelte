<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import { page } from '$app/state';
  import { thref } from '#lib/tenant.js';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import ProfileKindBadge from './ProfileKindBadge.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import { untrack, type Snippet } from 'svelte';
  import type { components } from '#lib/generated/api-types.js';
  import { profileLists, type ProfileListKind } from '#lib/scope.svelte.js';
  import { PROFILE_KINDS } from '#lib/profileKinds.js';
  import { firstNames } from '#lib/profileUsage.js';
  import { KeyedContent } from '#lib/keyedContent.svelte.js';

  type Profile = components['schemas']['Profile'];
  type ProfileKind = ProfileListKind;

  interface Props {
    /** Which profile family this drill-down belongs to. */
    kind: ProfileKind;
    /** Editor body — receives the resolved profile context. */
    children: Snippet<[{ id: string; isDefault: boolean; standalone: boolean; inheritsFrom: string | null; name: string }]>;
  }

  let { kind, children }: Props = $props();

  // The feature root doubles as the profile-list view (Profiles is its first
  // tab), so "back" lands on the list this card was opened from.
  const info = $derived(PROFILE_KINDS[kind]);
  const featureRoot = $derived(info.root);
  const featureLabel = $derived(info.label);

  // `shared` is the stable route alias for the tenant's Default profile of this
  // kind — the baseline every Layered profile builds on (mirrors the still-valid
  // `view=shared` rule query). Resolve it to the Default's UUID so the route
  // loads the Default profile instead of 400ing on a non-UUID id; any other
  // segment is already a profile UUID and passes straight through.
  const routeId = $derived(page.params.id ?? '');
  // The profile id the route resolves to, as one visit of the route
  // (`KeyedContent`): the alias is resolved by a read, and an answer that lands
  // after the route moved on is dropped — it would open the Default under
  // another profile's address.
  const resolved = new KeyedContent<string>();
  const id = $derived(resolved.value ?? '');

  async function resolveRouteId() {
    const visit = resolved.show(routeId);
    loadError = '';
    if (routeId !== 'shared') {
      resolved.land(visit, routeId);
      return;
    }
    // The Default is the first of the list.
    const { data, error } = await adminApi.GET('/api/v1/admin/profiles', { params: { query: { kind, limit: 1 } } });
    const first = data?.items[0];
    if (!resolved.land(visit, first?.is_default ? first.id : '') || first?.is_default) return;
    loadError = extractError(error, m.profile_open_failed());
    loading = false;
  }

  // The route alone re-runs it: the resolution writes the state it reads.
  $effect(() => {
    void routeId;
    untrack(() => void resolveRouteId());
  });

  let slug = $derived(page.params.slug ?? '');
  // The profile shown, as one visit of its id (`KeyedContent`): an answer
  // issued under an earlier visit — another profile's, or this one's before a
  // reload — is dropped when it lands.
  const shown = new KeyedContent<Profile>();
  const profile = $derived(shown.value);
  let loading = $state(true);
  let loadError = $state('');
  // Bumped after a reset so the editor body re-mounts and reloads its content.
  let bodyNonce = $state(0);
  let confirmReset = $state(false);
  let resetting = $state(false);

  async function load() {
    const asked = id;
    const visit = shown.show(asked);
    loading = true;
    loadError = '';
    const { data, error } = await adminApi.GET('/api/v1/admin/profiles/{id}', {
      params: { path: { id: asked } },
    });
    // Another profile was opened meanwhile: its own load owns the page.
    if (!shown.land(visit, error ? null : (data ?? null))) return;
    if (error) loadError = extractError(error, m.profile_open_failed());
    loading = false;
  }

  $effect(() => {
    if (id) load();
  });

  /** The workspaces an edit here reaches. */
  const usedBy = $derived(profile?.used_by.map((w) => w.name) ?? []);

  const name = $derived(profile?.name ?? '');
  const isDefault = $derived(profile?.is_default ?? false);
  const standalone = $derived(profile?.standalone ?? false);
  // "Reset to seed" restores the built-in defaults — only meaningful where the
  // profile owns its content (the Default base, or a Standalone copy).
  const canReset = $derived(isDefault || standalone);

  async function doReset() {
    const asked = shown.key;
    if (!asked) return;
    const visit = shown.visit;
    confirmReset = false;
    resetting = true;
    const { error } = await adminApi.POST('/api/v1/admin/profiles/{id}/actions/reset-to-seed', {
      params: { path: { id: asked } },
    });
    resetting = false;
    // Another profile was opened meanwhile: nothing here is about it.
    if (!shown.isCurrent(visit)) return;
    if (error) {
      toast.error(m.profile_reset_failed(), { body: extractError(error) });
      return;
    }
    toast.success(m.profile_reset_done());
    // The workspace pickers read what a reset changes: a mode, a lock.
    void profileLists.load(kind);
    await load();
    bodyNonce += 1;
  }
</script>

<div class="mb-4">
  <a href={thref(slug, featureRoot)} class="text-xs text-(--text-secondary) hover:text-(--text-primary)">‹ {featureLabel}</a>
</div>

{#if loading}
  <Skeleton variant="card" />
{:else if loadError}
  <ReadFailure title={m.profile_open_failed()} error={loadError} onretry={() => (id ? load() : resolveRouteId())} />
{:else if profile}
  <div class="mb-6 flex items-center justify-between gap-3">
    <div class="flex items-center gap-3">
      <h1 class="text-xl font-semibold text-(--text-primary)">{name}</h1>
      <ProfileKindBadge {isDefault} {standalone} standaloneOnly={info.standaloneOnly} />
    </div>
    {#if canReset}
      <button
        onclick={() => (confirmReset = true)}
        disabled={resetting}
        class="btn-secondary shrink-0"
      >{resetting ? m.profile_resetting() : m.profile_reset_seed()}</button>
    {/if}
  </div>
  {#if info.standaloneOnly}
    <p class="text-sm text-(--text-secondary) mb-4">
      {isDefault
        ? m.profile_reach_default()
        : m.profile_reach_assigned()}
      <span class="block mt-1" data-testid="profile-reach" title={usedBy.join(', ')}>{usedBy.length === 0
        ? m.profile_reach_none()
        : usedBy.length === 1
          ? m.profile_reach_one({ name: usedBy[0] })
          : m.profile_reach_other({ count: usedBy.length, names: firstNames(usedBy) })}</span>
    </p>
  {:else if isDefault}
    <p class="text-sm text-(--text-secondary) mb-4">{m.profile_about_default()}</p>
  {:else if standalone}
    <p class="text-sm text-(--text-secondary) mb-4">{m.profile_about_standalone()}</p>
  {:else}
    <p class="text-sm text-(--text-secondary) mb-4">{m.profile_about_layered()}</p>
  {/if}

  {#key bodyNonce}
    {@render children({ id, isDefault, standalone, inheritsFrom: profile.inherits_from ?? null, name })}
  {/key}
{/if}

<ConfirmDialog
  open={confirmReset}
  title={m.profile_reset_seed()}
  message={info.resetAsk(isDefault)}
  confirmLabel={m.common_reset()}
  destructive
  onconfirm={doReset}
  oncancel={() => (confirmReset = false)}
/>
