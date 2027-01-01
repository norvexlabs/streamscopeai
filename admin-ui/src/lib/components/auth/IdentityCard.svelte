<script lang="ts">
  // One person of the Accounts list: both capabilities with their full state
  // (console role, gateway workspaces). The menu turns each on or off; the form
  // it opens owns the profile and the access level, removal included.
  import { page } from '$app/state';
  import type { components } from '#lib/generated/api-types.js';
  import ListRow from '#lib/components/ListRow.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import { scopeLabel } from '#lib/keyScopes.js';
  import { m } from '#lib/paraglide/messages.js';
  import { thref } from '#lib/tenant.js';

  type Person = components['schemas']['Person'];

  let {
    identity,
    busy = false,
    onEdit,
    onToggleConsole,
    onToggleGateway,
  }: {
    identity: Person;
    busy?: boolean;
    onEdit: (identity: Person) => void;
    onToggleConsole: (identity: Person) => void;
    onToggleGateway: (identity: Person) => void;
  } = $props();

  const slug = $derived(page.params.slug ?? '');
  const admin = $derived(identity.console);
  const gateway = $derived(identity.gateway);
</script>

{#snippet disabled()}<StatusChip label={m.common_disabled()} icon="blocked" tone="neutral" status="disabled" />{/snippet}

<ListRow testid="account-row" name={identity.email} description={identity.display_name ?? undefined} onopen={() => onEdit(identity)}>
  {#snippet about()}
    <dl class="mt-1.5 grid grid-cols-[auto_1fr] items-center gap-x-4 gap-y-1 text-xs text-(--text-secondary)">
      <dt>{m.auth_plane_console()}</dt>
      <dd class="flex flex-wrap items-center gap-1.5" data-testid="account-console">
        {#if admin}
          <TagBadge color={admin.role === 'read_only' ? 'amber' : 'blue'}>{scopeLabel(admin.role)}</TagBadge>
          {#if !admin.is_active}{@render disabled()}{/if}
        {:else}
          {m.auth_no_access()}
        {/if}
      </dd>
      <dt>{m.auth_plane_gateway()}</dt>
      <dd class="flex flex-wrap items-center gap-1.5" data-testid="account-gateway">
        {#if gateway}
          {#if !gateway.is_active}{@render disabled()}{/if}
          {#each gateway.workspaces as ws (ws.workspace_id)}
            <a href={thref(slug, `/workspaces/${ws.workspace_id}`)} class="hover:underline" title={m.auth_manage_membership()}>
              <TagBadge>{ws.workspace_name} · {ws.role === 'manager' ? m.portal_keys_role_manager() : m.portal_keys_role_member()}</TagBadge>
            </a>
          {:else}
            <span><RichText text={m.auth_no_workspaces()} links={{ workspaces: thref(slug, '/workspaces') }} /></span>
          {/each}
        {:else}
          {m.auth_no_access()}
        {/if}
      </dd>
    </dl>
  {/snippet}
  {#snippet actions()}
    {#if gateway}
      <a href={thref(slug, `/users?owner=${gateway.id}`)} class="text-xs text-(--accent) hover:underline">{m.common_keys()}</a>
    {/if}
    <RowMenu
      name={identity.email}
      busy={busy ? m.common_saving() : undefined}
      actions={[
        { label: m.common_edit(), run: () => onEdit(identity) },
        admin && { label: admin.is_active ? m.accounts_disable_console() : m.accounts_enable_console(), run: () => onToggleConsole(identity) },
        gateway && { label: gateway.is_active ? m.accounts_disable_gateway() : m.accounts_enable_gateway(), run: () => onToggleGateway(identity) },
      ]}
    />
  {/snippet}
</ListRow>
