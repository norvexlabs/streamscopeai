<script lang="ts">
  // One local MCP server, read before it is decided on: the command it starts,
  // the variables it needs, who has it, and the two answers. `server` is one
  // of the organisation's; without it, `entry` is a proposal, and approving
  // adds it to them.
  import { m } from '#lib/paraglide/messages.js';
  import { untrack } from 'svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import { blockOf } from '#lib/mcp/localServer.js';
  import { catalogFacts } from '#lib/mcp/serverJson.js';
  import { toast } from '#lib/toast.svelte.js';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import Switch from '#lib/components/forms/Switch.svelte';
  import CatalogLinks from '#lib/components/mcp/CatalogLinks.svelte';
  import type { components } from '#lib/generated/api-types.js';
  import ApproveControls from './ApproveControls.svelte';

  type Server = components['schemas']['McpLocalServer'];
  type Entry = components['schemas']['McpCatalogEntry'];
  type Package = components['schemas']['McpCatalogPackage'];

  interface Props {
    server: Server | null;
    entry: Entry | null;
    onclose: () => void;
    onchanged: () => void;
    /** Take it out of the library: the caller asks first. */
    onremove: () => void;
    /** Open the form of the server as it is now, or of the package to add. */
    onedit: (server: Server | null, pkg: Package | null) => void;
    oneditentry: (entry: Entry) => void;
  }
  let { server: given, entry, onclose, onchanged, onremove, onedit, oneditentry }: Props = $props();

  let server = $state(untrack(() => given));
  let index = $state(untrack(() => String(entry?.packages[0]?.index ?? 0)));
  const pkg = $derived(entry?.packages.find((p) => String(p.index) === index) ?? null);
  const facts = $derived(entry ? catalogFacts(entry.server_json) : null);
  const launch = $derived(server ? server.launch : pkg?.launch);
  const commandLine = $derived(server ? server.command_line : (pkg?.command_line ?? null));
  const name = $derived(server ? server.name : (facts?.title ?? ''));
  const filled = $derived((launch?.env ?? []).filter((e) => e.secret === true || e.value === undefined || e.value === null).map((e) => e.name));

  let approving = $state(false);
  let blocking = $state(false);
  let actionError = $state('');

  async function approve(profile: { id: string; name: string }, installed: boolean) {
    const from = entry && pkg ? { entry_id: entry.id, package_index: pkg.index } : undefined;
    approving = true;
    actionError = '';
    try {
      // A proposal is added and approved in one write: refused, it adds nothing.
      const { error } = server
        ? await adminApi.POST('/api/v1/admin/profiles/{id}/skills-mcp/actions/approve', {
            params: { path: { id: profile.id } },
            body: { kind: 'local_server', server_id: server.id, installed },
          })
        : await adminApi.POST('/api/v1/admin/local-mcp-servers', {
            body: { from, profiles: [{ id: profile.id, installed }] },
          });
      if (error) {
        actionError = extractError(error, m.skills_server_approve_failed());
        return;
      }
      toast.success(m.skills_approved_toast({ name, profile: profile.name }));
      onchanged();
      onclose();
    } finally {
      approving = false;
    }
  }

  async function toggle(row: Server, enabled: boolean) {
    const { data, error } = await adminApi.PATCH('/api/v1/admin/local-mcp-servers/{id}', { params: { path: { id: row.id } }, body: { enabled } });
    if (error || !data) {
      toast.error(enabled ? m.skills_server_on_failed({ name: row.name }) : m.skills_server_off_failed({ name: row.name }), { body: extractError(error), code: extractErrorCode(error) ?? undefined });
      return;
    }
    server = { ...row, enabled };
    onchanged();
  }

  const block = $derived(launch?.command ? blockOf(launch) : null);
  async function confirmBlock() {
    blocking = false;
    if (!block) return;
    const { error } = await adminApi.POST('/api/v1/admin/local-mcp-blocks', { body: { server: block, reason: '' } });
    if (error) {
      toast.error(m.skills_server_block_failed(), { body: extractError(error), code: extractErrorCode(error) ?? undefined });
      return;
    }
    toast.success(m.skills_blocked_toast({ name }));
    onchanged();
    onclose();
  }
</script>

{#snippet actions()}
  <div class="flex items-end justify-between gap-4 flex-wrap">
    <div class="flex items-center gap-4">
      <button type="button" onclick={onremove} class="text-sm text-(--error-text) hover:underline">{m.skills_remove_from_library()}</button>
      {#if block}
        <button type="button" onclick={() => (blocking = true)} class="text-sm text-(--error-text) hover:underline">{m.skills_block_everywhere()}</button>
      {/if}
    </div>
    {#if commandLine}
      <ApproveControls
        installedIn={server?.profiles.filter((p) => p.installed).map((p) => p.id) ?? []}
        approvedIn={server?.profiles.map((p) => p.id) ?? []}
        approvedLabel={m.skills_server_approved_there()}
        {approving}
        onapprove={approve}
      />
    {:else}
      <button type="button" onclick={() => onedit(null, pkg)} class="btn-primary">{m.skills_server_type_command()}</button>
    {/if}
  </div>
{/snippet}

<Modal open title={name} {onclose} maxWidth="max-w-4xl" autoFocus="close-button" footer={actions}>
  <div class="space-y-4" data-testid="mcp-server-detail">
    <div class="flex items-end justify-between gap-4 flex-wrap">
      <div class="min-w-0">
        <p class="text-sm text-(--text-secondary)">{server?.description || facts?.description}</p>
        {#if server}
          <p class="text-xs text-(--text-tertiary) mt-1">{m.skills_server_slug()} <code class="font-mono">{server.slug}</code></p>
        {/if}
      </div>
      {#if !server && entry && entry.packages.length > 1}
        <FormField label={m.skills_server_package()} for="mcp-package">
          <SelectInput id="mcp-package" bind:value={index} fluid={false}>
            {#each entry.packages as p (p.index)}<option value={String(p.index)}>{p.identifier} · {p.registry_type}</option>{/each}
          </SelectInput>
        </FormField>
      {/if}
    </div>

    {#if server && server.profiles.length > 0}
      <p class="text-xs text-(--text-secondary)" data-testid="local-server-profiles">
        {m.skills_approved_in_sentence({
          names: server.profiles.map((p) => (p.installed ? m.skills_for_everyone({ name: p.name }) : p.name)).join(', '),
        })}
      </p>
    {/if}
    <FormError severity="warning" message={facts?.warning} />

    <div>
      <div class="flex items-center justify-between gap-4">
        <h4 class="text-sm font-medium text-(--text-primary)">{m.skills_server_starts()}</h4>
        {#if commandLine}
          <button type="button" onclick={() => onedit(server, pkg)} class="text-xs text-(--accent) hover:underline">{server ? m.common_edit() : m.skills_server_change_first()}</button>
        {/if}
      </div>
      {#if commandLine}
        <code class="mt-2 block break-all rounded-sm bg-(--bg-primary) px-3 py-2 font-mono text-xs text-(--text-primary)" data-testid="local-server-command-line">{commandLine}</code>
      {:else if pkg}
        <p class="text-xs text-(--text-secondary) mt-1" data-testid="catalog-package-underived">{pkg.underived_message}</p>
      {/if}
      {#if filled.length > 0}
        <p class="mt-2 text-xs text-(--text-secondary)">{m.skills_server_filled()} <code class="font-mono">{filled.join(', ')}</code></p>
      {/if}
      <p class="mt-2 text-xs text-(--text-secondary)">
        {m.skills_server_runs()}
      </p>
    </div>

    {#if server}
      {const row = $derived(server)}
      <div class="flex items-center justify-between gap-4 border-t border-(--border) pt-4">
        <div>
          <p id="server-offered" class="text-sm text-(--text-primary)">{m.skills_server_offered()}</p>
          <p class="text-xs text-(--text-secondary)">{m.skills_server_offered_help()}</p>
        </div>
        <Switch checked={row.enabled} aria-labelledby="server-offered" save={(next) => toggle(row, next)} data-testid="local-server-toggle" />
      </div>
    {/if}

    {#if entry}
      <div class="flex flex-wrap items-center gap-4 text-sm">
        <CatalogLinks website={facts?.website ?? null} repository={facts?.repository ?? null} />
        <button type="button" onclick={() => oneditentry(entry)} class="text-xs text-(--accent) hover:underline">{m.skills_server_edit_entry()}</button>
      </div>
    {/if}
    <FormError message={actionError} />
  </div>
</Modal>

<ConfirmDialog
  open={blocking}
  title={m.skills_server_block_title()}
  message={block && 'package' in block
    ? m.skills_server_block_package({ name: block.package })
    : m.skills_server_block_command()}
  confirmLabel={m.common_block()}
  destructive
  onconfirm={confirmBlock}
  oncancel={() => (blocking = false)}
/>
