<script lang="ts">
  // What no run starts with, in every workspace: skills and local MCP servers.
  import { m } from '#lib/paraglide/messages.js';
  import { onMount } from 'svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode, fetchAllPages } from '#lib/api-helpers.js';
  import { formatDate } from '#lib/formatters.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { toast } from '#lib/toast.svelte.js';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';

  type Line = { id: string; of: 'skill' | 'server'; what: string; name: string; reason: string; created_at: string };

  let lines = $state<Line[]>([]);
  let loading = $state(true);
  let loadError = $state('');
  let removing = $state<Line | null>(null);

  async function load() {
    loading = true;
    loadError = '';
    try {
      const [skills, servers] = await Promise.all([
        fetchAllPages((offset, limit) => adminApi.GET('/api/v1/admin/skill-blocks', { params: { query: { offset, limit } } })),
        fetchAllPages((offset, limit) => adminApi.GET('/api/v1/admin/local-mcp-blocks', { params: { query: { offset, limit } } })),
      ]);
      lines = [
        ...skills.map((b): Line => ({
          id: b.id, of: 'skill', what: b.name ? m.skills_block_skill_all() : m.skills_block_skill_one(), name: b.name ?? b.hash ?? '', reason: b.reason, created_at: b.created_at,
        })),
        ...servers.map((b): Line => ({
          id: b.id,
          of: 'server',
          what: 'package' in b.server ? m.skills_block_package_all() : m.skills_block_command(),
          name: 'package' in b.server ? b.server.package : b.server.command.join(' '),
          reason: b.reason,
          created_at: b.created_at,
        })),
      ].sort((a, b) => b.created_at.localeCompare(a.created_at));
    } catch (e: unknown) {
      loadError = extractError(e, m.skills_block_load_failed());
    } finally {
      loading = false;
    }
  }
  onMount(load);

  // ── Block ──
  const form = useDirtyForm();
  let adding = $state(false);
  let kind = $state<'skill' | 'package'>('skill');
  let name = $state('');
  let reason = $state('');
  let saving = $state(false);
  let addError = $state<string | null>(null);

  export function openAdd() {
    kind = 'skill';
    name = '';
    reason = '';
    addError = null;
    adding = true;
    form.markClean();
  }

  async function add() {
    saving = true;
    addError = null;
    const { error } =
      kind === 'skill'
        ? await adminApi.POST('/api/v1/admin/skill-blocks', { body: { name: name.trim(), reason: reason.trim() } })
        : await adminApi.POST('/api/v1/admin/local-mcp-blocks', { body: { server: { package: name.trim() }, reason: reason.trim() } });
    saving = false;
    if (error) {
      addError = extractError(error, m.skills_block_failed());
      return;
    }
    form.markClean();
    adding = false;
    toast.success(m.skills_blocked_toast({ name: name.trim() }));
    await load();
  }

  async function remove() {
    const line = removing;
    removing = null;
    if (!line) return;
    const params = { path: { id: line.id } };
    const { error } =
      line.of === 'skill'
        ? await adminApi.DELETE('/api/v1/admin/skill-blocks/{id}', { params })
        : await adminApi.DELETE('/api/v1/admin/local-mcp-blocks/{id}', { params });
    if (error) {
      toast.error(m.skills_unblock_failed(), { body: extractError(error), code: extractErrorCode(error) ?? undefined });
      return;
    }
    toast.success(m.skills_unblocked_toast({ name: line.name }));
    await load();
  }
</script>

<p class="text-xs text-(--text-secondary) mb-4 max-w-3xl">
  {m.skills_block_help()}
</p>

<div class="rounded-lg border border-(--border) bg-(--bg-card) overflow-hidden">
  {#if loadError}
    <div class="p-4"><FormError message={loadError} /></div>
  {:else if loading && lines.length === 0}
    <div class="px-4 py-3"><Skeleton variant="row" /></div>
  {:else if lines.length === 0}
    <EmptyState title={m.skills_block_empty()} body={m.skills_block_empty_help()} />
  {:else}
    <div class="divide-y divide-(--border)">
      {#each lines as l (l.id)}
        <div class="px-4 py-3 flex items-center justify-between gap-4" data-testid="block-row">
          <div class="min-w-0">
            <p class="text-sm font-medium text-(--text-primary) break-all">{l.name}</p>
            <p class="text-xs text-(--text-secondary) mt-0.5">{l.what} · {formatDate(l.created_at)}{l.reason ? ` · ${l.reason}` : ''}</p>
          </div>
          <button type="button" onclick={() => (removing = l)} class="text-xs text-(--error-text) hover:underline shrink-0">{m.skills_unblock()}</button>
        </div>
      {/each}
    </div>
  {/if}
</div>

<FormModal
  open={adding}
  title={m.skills_block_add_title()}
  {form}
  {saving}
  error={addError}
  saveLabel={m.common_block()}
  saveDisabled={!name.trim()}
  saveDisabledHint={m.skills_block_name_hint()}
  onclose={() => (adding = false)}
  onsave={add}
>
  <div class="space-y-4">
    <FormField label={m.skills_block_what()} for="block-kind">
      <SelectInput id="block-kind" bind:value={kind} onchange={form.markDirty}>
        <option value="skill">{m.skills_block_kind_skill()}</option>
        <option value="package">{m.skills_block_kind_package()}</option>
      </SelectInput>
    </FormField>
    <FormField
      label={m.common_name()}
      for="block-name"
      help={kind === 'skill' ? m.skills_block_name_skill_help() : m.skills_block_name_package_help()}
    >
      <TextInput id="block-name" bind:value={name} oninput={form.markDirty} mono placeholder={kind === 'skill' ? 'release-notes' : '@acme/mcp-server' /* i18n-ok: example names */} />
    </FormField>
    <FormField label={m.skills_block_reason()} for="block-reason" help={m.skills_block_reason_help()}>
      <TextInput id="block-reason" bind:value={reason} oninput={form.markDirty} />
    </FormField>
  </div>
</FormModal>

<ConfirmDialog
  open={removing !== null}
  title={m.skills_unblock()}
  message={removing ? m.skills_unblock_body({ name: removing.name }) : ''}
  confirmLabel={m.skills_unblock()}
  onconfirm={remove}
  oncancel={() => (removing = null)}
/>
