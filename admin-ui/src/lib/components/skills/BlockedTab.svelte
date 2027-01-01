<script lang="ts">
  // What no run starts with, in every workspace: skills and local MCP servers.
  import { m } from '#lib/paraglide/messages.js';
  import { onMount } from 'svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode, fetchAllPages } from '#lib/api-helpers.js';
  import { ask } from '#lib/ask.svelte.js';
  import { formatDate } from '#lib/formatters.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { LatestRead } from '#lib/latestRead.js';
  import { toast } from '#lib/toast.svelte.js';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';

  type Line = { id: string; of: 'skill' | 'server'; what: string; name: string; reason: string; created_at: string };

  let lines = $state<Line[]>([]);
  let loading = $state(true);
  let loadError = $state('');

  const reads = new LatestRead();
  async function load() {
    const landed = reads.begin(null);
    try {
      const [skills, servers] = await Promise.all([
        fetchAllPages((offset, limit) => adminApi.GET('/api/v1/admin/skill-blocks', { params: { query: { offset, limit } } })),
        fetchAllPages((offset, limit) => adminApi.GET('/api/v1/admin/local-mcp-blocks', { params: { query: { offset, limit } } })),
      ]);
      if (!landed()) return;
      loadError = '';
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
      if (!landed()) return;
      loadError = extractError(e);
    }
    loading = false;
  }
  onMount(() => void load());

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

  async function remove(line: Line) {
    if (!(await ask({ title: m.skills_unblock(), message: m.skills_unblock_body({ name: line.name }), confirmLabel: m.skills_unblock() }))) return;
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

<p class="mb-3 max-w-3xl text-sm text-(--text-secondary)">{m.skills_block_help()}</p>

<ListCard
  {loading}
  error={loadError}
  errorTitle={m.skills_block_load_failed()}
  onretry={() => void load()}
  empty={lines.length === 0}
  emptyTitle={m.skills_block_empty()}
  emptyBody={m.skills_block_empty_help()}
>
  {#each lines as l (l.id)}
    <ListRow testid="block-row" name={l.name} description={[l.what, formatDate(l.created_at), l.reason].filter(Boolean).join(' · ')}>
      {#snippet actions()}
        <button type="button" onclick={() => void remove(l)} class="text-xs text-(--accent) hover:underline">{m.skills_unblock()}</button>
      {/snippet}
    </ListRow>
  {/each}
</ListCard>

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
