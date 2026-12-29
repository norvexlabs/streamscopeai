<script lang="ts">
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode, restoredText } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import Copyable from '#lib/components/Copyable.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import { API_FORMATS } from '#lib/constants.js';
  import type { components } from '#lib/generated/api-types.js';
  import RichText from '#lib/components/RichText.svelte';
  import { m } from '#lib/paraglide/messages.js';

  type ClientProfile = components['schemas']['ClientProfile'];
  type ClientProfileTemplate = components['schemas']['ClientProfileTemplate'];
  type CompanionTemplate = components['schemas']['CompanionTemplate'];
  type TemplateFormat = components['schemas']['TemplateFormat'];
  type TemplateKind = components['schemas']['TemplateKind'];
  type McpAuthMode = components['schemas']['McpAuthMode'];
  type KeyDelivery = components['schemas']['KeyDelivery'];
  type LocalMcpForm = components['schemas']['LocalMcpForm'];
  type McpDisabledForm = components['schemas']['McpDisabledForm'];
  type PlaceholderRef = components['schemas']['PlaceholderRef'];
  type ClientProfilePreview = components['schemas']['ClientProfilePreview'];

  interface Props { activate?: boolean; }
  let { activate = true }: Props = $props();

  const FORMATS: TemplateFormat[] = ['json', 'yaml', 'toml', 'shell', 'text'];
  const KINDS: TemplateKind[] = ['llm', 'mcp', 'combined', 'instructions'];
  const MCP_AUTH_MODES: McpAuthMode[] = ['static', 'spec_oauth'];
  const KEY_DELIVERY: KeyDelivery[] = ['config', 'environment'];
  const LOCAL_MCP: { value: LocalMcpForm; label: string }[] = [
    { value: 'none', label: m.client_tpl_local_none() },
    { value: 'config', label: m.client_tpl_local_config() },
    { value: 'project', label: m.client_tpl_local_project() },
  ];

  /** Set a template's local-MCP form. "Not written" is the field's absence,
   *  so a template that never declared one is saved as it was loaded. */
  function setLocalMcp(t: ClientProfileTemplate, value: string) {
    const picked = LOCAL_MCP.find((o) => o.value === value)?.value ?? 'none';
    if (picked === 'none') delete t.local_mcp;
    else t.local_mcp = picked;
    form.markDirty();
  }

  const MCP_DISABLED: { value: McpDisabledForm; label: string }[] = [
    { value: 'none', label: m.client_tpl_off_none() },
    { value: 'member', label: m.client_tpl_off_member() },
    { value: 'list', label: m.client_tpl_off_list() },
    { value: 'project', label: m.client_tpl_off_project() },
  ];

  /** Set a template's off form. "Not written" is the field's absence, as for
   *  the local-MCP form. */
  function setMcpDisabled(t: ClientProfileTemplate, value: string) {
    const picked = MCP_DISABLED.find((o) => o.value === value)?.value ?? 'none';
    if (picked === 'none') delete t.mcp_disabled;
    else t.mcp_disabled = picked;
    form.markDirty();
  }

  const ID_PATTERN = /^[a-z0-9_-]+$/;

  let profiles = $state<ClientProfile[]>([]);
  let loading = $state(true);
  let loaded = $state(false);
  let filterSource = $state<'all' | 'builtin' | 'custom'>('all');

  const form = useDirtyForm();

  let showAdd = $state(false);
  let editingId = $state<string | null>(null);
  let saving = $state(false);

  let draft = $state<ClientProfile>(emptyDraft());
  let draftOriginalId = $state('');

  let confirmDelete = $state<{ open: boolean; profile: ClientProfile | null }>({ open: false, profile: null });
  let resetModalOpen = $state(false);
  let resetRunning = $state(false);

  let placeholders = $state<PlaceholderRef[]>([]);
  let showPlaceholders = $state(false);
  let preview = $state<ClientProfilePreview | null>(null);
  let previewing = $state(false);

  $effect(() => {
    if (activate && !loaded) void load();
  });

  async function load() {
    loading = true;
    const { data, error: err } = await adminApi.GET('/api/v1/admin/client-profiles', {
      params: { query: { limit: 100, offset: 0 } },
    });
    loading = false;
    loaded = true;
    if (err) {
      toast.error(m.client_prof_err_load(), { body: extractError(err), code: extractErrorCode(err) ?? undefined });
      return;
    }
    profiles = data?.items ?? [];
  }

  /** The reference is served from the same dictionary save-time validation
   *  renders against, so it cannot drift from what the API will accept. */
  async function loadPlaceholders() {
    if (placeholders.length > 0) return;
    const { data, error: err } = await adminApi.GET('/api/v1/admin/client-profiles/placeholders', {});
    if (err) {
      toast.error(m.client_prof_err_placeholders(), { body: extractError(err), code: extractErrorCode(err) ?? undefined });
      return;
    }
    placeholders = data?.placeholders ?? [];
  }

  function emptyDraft(): ClientProfile {
    return {
      id: '',
      label: '',
      homepage: '',
      builtin: false,
      supports_llm: false,
      supports_mcp: false,
      templates: [emptyTemplate()],
    };
  }

  function emptyTemplate(): ClientProfileTemplate {
    return { title: '', body: '', format: 'yaml', kind: 'llm', key_delivery: 'config', companions: [] };
  }

  function emptyCompanion(): CompanionTemplate {
    return { path: null, format: 'shell', title: '', instructions: '', body: '' };
  }

  async function openAdd() {
    // Await the discard confirmation before clobbering edit state — without
    // the await the unawaited Promise resolves later while the code below
    // unconditionally replaces draft / editingId, losing the user's edits.
    if (editingId) {
      if (!(await form.confirmDiscard())) return;
      editingId = null;
      form.markClean();
    }
    draft = emptyDraft();
    draftOriginalId = '';
    preview = null;
    showAdd = true;
    form.markClean();
    void loadPlaceholders();
  }

  async function openEdit(p: ClientProfile) {
    if (showAdd) {
      if (!(await form.confirmDiscard())) return;
      showAdd = false;
      form.markClean();
    }
    draft = JSON.parse(JSON.stringify(p)) as ClientProfile;
    // `companions` is omitted from the wire when empty, so normalise before
    // binding — the editor mutates the array in place.
    for (const t of draft.templates) t.companions ??= [];
    draftOriginalId = p.id;
    editingId = p.id;
    preview = null;
    form.markClean();
    void loadPlaceholders();
  }

  async function cancelAdd() {
    if (!(await form.confirmDiscard())) return;
    showAdd = false;
    form.markClean();
  }

  async function cancelEdit() {
    if (!(await form.confirmDiscard())) return;
    editingId = null;
    form.markClean();
  }

  function addTemplate() {
    draft.templates = [...draft.templates, emptyTemplate()];
    form.markDirty();
  }

  function removeTemplate(idx: number) {
    if (draft.templates.length <= 1) return;
    draft.templates = draft.templates.filter((_, i) => i !== idx);
    form.markDirty();
  }

  function addCompanion(idx: number) {
    const t = draft.templates[idx];
    t.companions = [...(t.companions ?? []), emptyCompanion()];
    draft.templates = [...draft.templates];
    form.markDirty();
  }

  function removeCompanion(idx: number, cIdx: number) {
    const t = draft.templates[idx];
    t.companions = (t.companions ?? []).filter((_, i) => i !== cIdx);
    draft.templates = [...draft.templates];
    form.markDirty();
  }

  function draftError(): string | null {
    if (!draft.label.trim()) return m.client_prof_need_label();
    if (!showAdd && !draftOriginalId) return m.client_prof_no_target();
    if (showAdd) {
      if (!draft.id.trim()) return m.client_prof_need_id();
      if (!ID_PATTERN.test(draft.id)) return m.client_prof_bad_id({ pattern: '^[a-z0-9_-]+$' });
    }
    if (draft.templates.length === 0) return m.client_prof_need_template();
    for (const [i, t] of draft.templates.entries()) {
      if (!t.title.trim()) return m.client_tpl_need_title({ n: i + 1 });
      if (!t.body.trim()) return m.client_tpl_need_body({ n: i + 1 });
      for (const [j, c] of (t.companions ?? []).entries()) {
        if (!c.title.trim()) return m.client_tpl_companion_need_title({ n: i + 1, companion: j + 1 });
        if (!c.body.trim()) return m.client_tpl_companion_need_body({ n: i + 1, companion: j + 1 });
      }
    }
    return null;
  }

  /** Renders the draft through the identical code path save-time validation
   *  uses, so a clean preview IS a save that will pass. */
  async function runPreview() {
    const err = draftError();
    if (err) {
      toast.error(err);
      return;
    }
    previewing = true;
    const { data, error: apiErr } = await adminApi.POST('/api/v1/admin/client-profiles/actions/preview', { body: draft });
    previewing = false;
    if (apiErr) {
      preview = null;
      toast.error(m.client_prof_err_preview(), { body: extractError(apiErr), code: extractErrorCode(apiErr) ?? undefined });
      return;
    }
    preview = data ?? null;
  }

  async function save() {
    const err = draftError();
    if (err) {
      toast.error(err);
      return;
    }
    saving = true;
    if (showAdd) {
      const { data, error: err } = await adminApi.POST('/api/v1/admin/client-profiles', { body: draft });
      saving = false;
      if (err) {
        toast.error(m.client_prof_err_save(), { body: extractError(err), code: extractErrorCode(err) ?? undefined });
        return;
      }
      if (data) {
        toast.success(m.client_prof_created({ name: data.label }));
        showAdd = false;
        form.markClean();
        await load();
      }
      return;
    }
    if (editingId) {
      const { data, error: err } = await adminApi.PUT('/api/v1/admin/client-profiles/{id}', {
        params: { path: { id: editingId } },
        body: draft,
      });
      saving = false;
      if (err) {
        toast.error(m.client_prof_err_save(), { body: extractError(err), code: extractErrorCode(err) ?? undefined });
        return;
      }
      if (data) {
        toast.success(m.client_prof_saved({ name: data.label }));
        editingId = null;
        form.markClean();
        await load();
      }
    }
  }

  async function reset(p: ClientProfile) {
    const { data, error: err } = await adminApi.POST('/api/v1/admin/client-profiles/{id}/actions/reset', {
      params: { path: { id: p.id } },
    });
    if (err) {
      toast.error(m.client_prof_err_reset(), { body: extractError(err), code: extractErrorCode(err) ?? undefined });
      return;
    }
    if (data) {
      toast.success(m.client_prof_reset({ name: data.label }));
      await load();
    }
  }

  /** The only way back to a builtin an operator deleted: a suppressed row is
   *  filtered out of every read, so it can no longer be addressed by id. */
  async function runReset() {
    resetRunning = true;
    const { data, error: err } = await adminApi.POST('/api/v1/admin/client-profiles/actions/reset', {});
    resetRunning = false;
    resetModalOpen = false;
    if (err) {
      toast.error(m.client_prof_err_reset(), { body: extractError(err), code: extractErrorCode(err) ?? undefined });
      return;
    }
    toast.success(m.client_prof_restored(), restoredText(data));
    await load();
  }

  function askDelete(p: ClientProfile) {
    confirmDelete = { open: true, profile: p };
  }

  async function performDelete() {
    const p = confirmDelete.profile;
    confirmDelete = { open: false, profile: null };
    if (!p) return;
    const { error: err } = await adminApi.DELETE('/api/v1/admin/client-profiles/{id}', {
      params: { path: { id: p.id } },
    });
    if (err) {
      toast.error(m.client_prof_err_delete(), { body: extractError(err), code: extractErrorCode(err) ?? undefined });
      return;
    }
    profiles = profiles.filter((q) => q.id !== p.id);
    toast.success(m.client_prof_deleted({ name: p.label }));
  }

  const builtinCount = $derived(profiles.filter((p) => p.builtin).length);
  const editedCount = $derived(profiles.filter((p) => !p.builtin).length);
  const visible = $derived(
    profiles.filter((p) =>
      filterSource === 'all' ? true : filterSource === 'builtin' ? p.builtin : !p.builtin,
    ),
  );
</script>

<div class="flex flex-wrap items-center gap-2 mb-4">
  <div class="text-xs text-(--text-secondary)">
    {#if !loading}
      {m.client_prof_counts({ builtin: builtinCount, edited: editedCount })}
    {/if}
  </div>
  <SelectInput bind:value={filterSource} fluid={false}>
    <option value="all">{m.client_prof_filter_all()}</option>
    <option value="builtin">{m.common_built_in()}</option>
    <option value="custom">{m.client_prof_filter_custom()}</option>
  </SelectInput>
  <button
    onclick={() => (resetModalOpen = true)}
    class="ml-auto px-3 py-1.5 text-xs border border-(--border) text-(--text-secondary) hover:text-(--text-primary) hover:border-(--error)/40 rounded-lg transition-colors"
  >
    {m.client_prof_reset_button()}
  </button>
  <button
    onclick={() => (showAdd ? cancelAdd() : openAdd())}
    class="px-3 py-1.5 bg-(--accent) hover:bg-(--accent-hover) rounded-lg text-(--accent-fg) text-xs font-medium transition-colors"
  >
    {showAdd ? m.common_cancel() : m.client_prof_add()}
  </button>
</div>

{#if showAdd}
  {@render draftForm(false)}
{/if}

<div class="rounded-lg border border-(--border) bg-(--bg-card) overflow-hidden">
  {#if loading}
    <div class="divide-y divide-(--border)">
      {#each Array(4) as _, i (i)}
        <div class="px-4 py-3"><Skeleton variant="row" /></div>
      {/each}
    </div>
  {:else if visible.length === 0 && !showAdd}
    <EmptyState
      title={m.client_prof_empty()}
      body={m.client_prof_empty_body()}
    />
  {:else}
    <div class="divide-y divide-(--border)">
      {#each visible as p (p.id)}
        {#if editingId === p.id}
          {@render draftForm(true)}
        {:else}
          <div class="px-4 py-3 flex items-center justify-between gap-3">
            <div class="flex items-center gap-2 min-w-0">
              <span class="text-sm font-medium text-(--text-primary) truncate">{p.label}</span>
              <Copyable value={p.id} />
              {#if p.supports_llm}
                <span class="px-1.5 py-0.5 text-[10px] rounded-sm bg-(--bg-primary) text-(--text-secondary) border border-(--border)">LLM</span>
              {/if}
              {#if p.supports_mcp}
                <span class="px-1.5 py-0.5 text-[10px] rounded-sm bg-(--bg-primary) text-(--text-secondary) border border-(--border)">MCP</span>
              {/if}
              {#if p.builtin}
                <span class="px-1.5 py-0.5 text-[10px] rounded-sm bg-(--bg-primary) text-(--text-secondary) border border-(--border)">{m.client_prof_badge_builtin()}</span>
              {:else}
                <span class="px-1.5 py-0.5 text-[10px] rounded-sm bg-(--info-bg) text-(--info-text) border border-(--info-border)">{m.client_prof_badge_edited()}</span>
              {/if}
              <span class="text-xs text-(--text-tertiary)">{p.templates.length === 1 ? m.client_prof_templates_one() : m.client_prof_templates_other({ count: p.templates.length })}</span>
            </div>
            <div class="flex items-center gap-3 shrink-0">
              <button onclick={() => openEdit(p)} class="text-xs text-(--accent) hover:underline">{m.common_edit()}</button>
              {#if p.seeded && !p.builtin}
                <button onclick={() => reset(p)} class="text-xs text-(--text-secondary) hover:text-(--text-primary) hover:underline" title={m.client_prof_reset_hint()}>{m.common_reset()}</button>
              {/if}
              <button onclick={() => askDelete(p)} class="text-xs text-(--error) hover:underline">{m.common_delete()}</button>
            </div>
          </div>
        {/if}
      {/each}
    </div>
  {/if}
</div>

{#snippet draftForm(isEdit: boolean)}
  <div class="px-4 py-4 bg-(--bg-primary)/30 {isEdit ? '' : 'border border-(--border) rounded-lg mb-4'}">
    <div class="grid grid-cols-1 md:grid-cols-2 gap-3 mb-4">
      <label class="block text-xs text-(--text-secondary)">{isEdit ? m.client_prof_id_read_only() : m.client_prof_id()}
        <input
          bind:value={draft.id}
          oninput={form.markDirty}
                    readonly={isEdit}
          placeholder={/* i18n-ok: an example id */ 'claude-code'}
          class="w-full mt-1 px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm font-mono {isEdit ? 'opacity-60' : ''}"
        />
      </label>
      <label class="block text-xs text-(--text-secondary)">{m.client_prof_label()}
        <input
                    bind:value={draft.label}
          oninput={form.markDirty}
                    placeholder={/* i18n-ok: a product name */ 'Claude Code'}
          class="w-full mt-1 px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm"
        />
      </label>
      <label class="block text-xs text-(--text-secondary) md:col-span-2">{m.client_prof_homepage()}
        <input
          bind:value={draft.homepage}
          oninput={form.markDirty}
          placeholder="https://docs.example.com/clients/foo"
          class="w-full mt-1 px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm"
        />
      </label>
      <label class="block text-xs text-(--text-secondary) md:col-span-2">{m.client_prof_launch()}
        <input
          bind:value={draft.launch_command}
          oninput={form.markDirty}
                    placeholder={/* i18n-ok: a command */ 'goose'}
          class="w-full mt-1 px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm font-mono"
        />
        <span class="block mt-1 opacity-70">{m.client_prof_launch_help()}</span>
      </label>
      <label class="inline-flex items-center gap-2 text-xs text-(--text-secondary)">
        <input type="checkbox" bind:checked={draft.supports_llm} onchange={form.markDirty} class="rounded-sm border-(--border) bg-(--bg-primary) text-(--accent) focus:ring-(--accent)" />
        {m.client_prof_supports_llm()}
      </label>
      <label class="inline-flex items-center gap-2 text-xs text-(--text-secondary)">
        <input type="checkbox" bind:checked={draft.supports_mcp} onchange={form.markDirty} class="rounded-sm border-(--border) bg-(--bg-primary) text-(--accent) focus:ring-(--accent)" />
        {m.client_prof_supports_mcp()}
      </label>
    </div>

    <div class="flex items-center justify-between mb-2">
      <span class="text-xs font-semibold text-(--text-primary) uppercase tracking-wider">{m.client_prof_templates_heading({ count: draft.templates.length })}</span>
      <button onclick={addTemplate} class="text-xs text-(--accent) hover:underline">{m.client_prof_add_template()}</button>
    </div>

    <div class="space-y-3">
      {#each draft.templates as t, i (i)}
        <div class="rounded-lg border border-(--border) bg-(--bg-secondary) p-3 space-y-2">
          <div class="flex items-center justify-between">
            <span class="text-xs text-(--text-tertiary)">{m.client_tpl_number({ n: i + 1 })}</span>
            {#if draft.templates.length > 1}
              <button onclick={() => removeTemplate(i)} class="text-xs text-(--error) hover:underline">{m.common_remove()}</button>
            {/if}
          </div>
          <div class="grid grid-cols-1 md:grid-cols-2 gap-2">
            <label class="block text-xs text-(--text-secondary)">{m.client_tpl_title()}
              <input bind:value={t.title} oninput={form.markDirty} placeholder={m.client_tpl_title_example()} class="w-full mt-1 px-3 py-1.5 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm" />
            </label>
            <label class="block text-xs text-(--text-secondary)">{m.client_tpl_kind()}
              <SelectInput bind:value={t.kind} onchange={form.markDirty} class="mt-1">
                {#each KINDS as k}
                  <option value={k}>{k}</option>
                {/each}
              </SelectInput>
            </label>
            <label class="block text-xs text-(--text-secondary)">{m.client_tpl_format()}
              <SelectInput bind:value={t.format} onchange={form.markDirty} class="mt-1">
                {#each FORMATS as f}
                  <option value={f}>{f}</option>
                {/each}
              </SelectInput>
            </label>
            <label class="block text-xs text-(--text-secondary)">{m.client_tpl_filename()}
              <input bind:value={t.filename} oninput={form.markDirty} placeholder=".opencode.json" class="w-full mt-1 px-3 py-1.5 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm font-mono" />
            </label>
            <label class="block text-xs text-(--text-secondary)">{m.client_tpl_protocol()}
              <SelectInput bind:value={t.protocol} onchange={form.markDirty} class="mt-1">
                <option value={null}>—</option>
                {#each API_FORMATS as p}
                  <option value={p.value}>{p.label}</option>
                {/each}
              </SelectInput>
            </label>
            <label class="block text-xs text-(--text-secondary)">{m.client_tpl_route_tag()}
              <input bind:value={t.route_tag} oninput={form.markDirty} placeholder={/* i18n-ok: an example tag */ 'claude-code'} class="w-full mt-1 px-3 py-1.5 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm" />
            </label>
            <label class="block text-xs text-(--text-secondary)">{m.client_tpl_project_filename()}
              <input bind:value={t.project_filename} oninput={form.markDirty} placeholder=".claude/settings.json" class="w-full mt-1 px-3 py-1.5 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm font-mono" />
            </label>
            {#if t.kind === 'mcp' || t.kind === 'combined'}
              <label class="block text-xs text-(--text-secondary)">{m.client_tpl_mcp_auth()}
                <SelectInput bind:value={t.mcp_auth_mode} onchange={form.markDirty} class="mt-1">
                    {#each MCP_AUTH_MODES as mode}
                    <option value={mode}>{mode}</option>
                  {/each}
                </SelectInput>
              </label>
            {/if}
            {#if t.kind !== 'mcp'}
              <label class="block text-xs text-(--text-secondary)">{m.client_tpl_key_delivery()}
                <SelectInput bind:value={t.key_delivery} onchange={form.markDirty} class="mt-1">
                  {#each KEY_DELIVERY as k}
                    <option value={k}>{k}</option>
                  {/each}
                </SelectInput>
                <span class="block mt-1 opacity-70">
                  <RichText text={m.client_tpl_key_delivery_config()} />
                  <RichText text={m.client_tpl_key_delivery_env()} />
                </span>
              </label>
            {/if}
            {#if t.kind === 'mcp' || t.kind === 'combined'}
              <label class="block text-xs text-(--text-secondary)">{m.client_tpl_local()}
                <SelectInput
                  value={t.local_mcp ?? 'none'}
                  onchange={(e) => setLocalMcp(t, e.currentTarget.value)}
                  class="mt-1"
                  data-testid="template-local-mcp">
                  {#each LOCAL_MCP as o}
                    <option value={o.value}>{o.label}</option>
                  {/each}
                </SelectInput>
                <span class="block mt-1 opacity-70">
                  <RichText
                    text={m.client_tpl_local_help({ if_local: '{{#if local}}', each_server: '{{#each mcp_servers}}', value: '{{value}}', name: '{{name}}', quoted: '{{quoted value}}' })}
                    codeClass=""
                  />
                  {#if (t.local_mcp ?? 'none') === 'none'}
                    {m.client_tpl_local_none_help()}
                  {/if}
                </span>
              </label>
              <label class="block text-xs text-(--text-secondary)">{m.client_tpl_off()}
                <SelectInput
                  value={t.mcp_disabled ?? 'none'}
                  onchange={(e) => setMcpDisabled(t, e.currentTarget.value)}
                  class="mt-1"
                  data-testid="template-mcp-disabled">
                  {#each MCP_DISABLED as o}
                    <option value={o.value}>{o.label}</option>
                  {/each}
                </SelectInput>
                <span class="block mt-1 opacity-70">
                  <RichText text={m.client_tpl_off_help({ each_server: '{{#each mcp_servers}}', unless: '{{#unless enabled}}' })} codeClass="" />
                </span>
              </label>
            {/if}
          </div>
          <label class="flex items-start gap-2 text-xs text-(--text-secondary)">
            <input
              type="checkbox"
              bind:checked={t.usable_as_tool}
              onchange={form.markDirty}
              data-testid="template-usable-as-tool"
              class="mt-0.5 rounded-sm border-(--border) bg-(--bg-primary) text-(--accent) focus:ring-(--accent)" />
            <span>
              {m.client_tpl_as_tool()}
              <span class="block mt-1 opacity-70">
                <RichText text={m.client_tpl_as_tool_help()} codeClass="" />
              </span>
            </span>
          </label>
          <label class="block text-xs text-(--text-secondary)">{m.client_tpl_instructions()}
            <textarea bind:value={t.instructions} oninput={form.markDirty} rows="2" class="w-full mt-1 px-3 py-1.5 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm"></textarea>
          </label>
          <label class="block text-xs text-(--text-secondary)">{m.client_tpl_body()}
            <textarea bind:value={t.body} oninput={form.markDirty} rows="8" spellcheck="false" class="w-full mt-1 px-3 py-1.5 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm font-mono"></textarea>
          </label>

          <div class="flex items-center justify-between pt-1">
            <span class="text-xs text-(--text-secondary)">{m.client_tpl_companions({ count: (t.companions ?? []).length })}</span>
            <button onclick={() => addCompanion(i)} class="text-xs text-(--accent) hover:underline">{m.client_tpl_add_companion()}</button>
          </div>
          <p class="text-[10px] text-(--text-tertiary)">
            <RichText text={m.client_tpl_companions_help()} codeClass="" />
          </p>
          {#each t.companions ?? [] as c, j (j)}
            <div class="rounded-lg border border-(--border) bg-(--bg-primary) p-3 space-y-2">
              <div class="flex items-center justify-between">
                <span class="text-xs text-(--text-tertiary)">{m.client_tpl_companion_number({ n: j + 1 })}</span>
                <button onclick={() => removeCompanion(i, j)} class="text-xs text-(--error) hover:underline">{m.common_remove()}</button>
              </div>
              <div class="grid grid-cols-1 md:grid-cols-2 gap-2">
                <label class="block text-xs text-(--text-secondary)">{m.client_tpl_path()}
                  <input bind:value={() => c.path ?? '', (v) => (c.path = v || null)} oninput={form.markDirty} placeholder="~/.config/tool/secrets.yaml" class="w-full mt-1 px-3 py-1.5 bg-(--bg-secondary) border border-(--border) rounded-lg text-(--text-primary) text-sm font-mono" />
                </label>
                <label class="block text-xs text-(--text-secondary)">{m.client_tpl_project_path()}
                  <input
                    bind:value={() => c.project_path ?? '', (v) => (c.project_path = v || null)}
                    oninput={form.markDirty}
                    placeholder=".mcp.json"
                    class="w-full mt-1 px-3 py-1.5 bg-(--bg-secondary) border border-(--border) rounded-lg text-(--text-primary) text-sm font-mono"
                  />
                </label>
                <label class="block text-xs text-(--text-secondary)">{m.client_tpl_format()}
                  <SelectInput bind:value={c.format} onchange={form.markDirty} class="mt-1">
                    {#each FORMATS as f}
                      <option value={f}>{f}</option>
                    {/each}
                  </SelectInput>
                </label>
                <label class="block text-xs text-(--text-secondary) md:col-span-2">{m.client_tpl_title()}
                  <input bind:value={c.title} oninput={form.markDirty} placeholder={/* i18n-ok: a product name and a file */ 'Goose · secrets.yaml'} class="w-full mt-1 px-3 py-1.5 bg-(--bg-secondary) border border-(--border) rounded-lg text-(--text-primary) text-sm" />
                </label>
              </div>
              <label class="block text-xs text-(--text-secondary)">{m.client_tpl_companion_instructions()}
                <textarea bind:value={c.instructions} oninput={form.markDirty} rows="2" class="w-full mt-1 px-3 py-1.5 bg-(--bg-secondary) border border-(--border) rounded-lg text-(--text-primary) text-sm"></textarea>
              </label>
              <label class="block text-xs text-(--text-secondary)">{m.client_tpl_body()}
                <textarea bind:value={c.body} oninput={form.markDirty} rows="4" spellcheck="false" class="w-full mt-1 px-3 py-1.5 bg-(--bg-secondary) border border-(--border) rounded-lg text-(--text-primary) text-sm font-mono"></textarea>
                <span class="block mt-1 opacity-70">
                  <RichText text={m.client_tpl_splice_help({ bare: 'KEY: {{api_key}}', quoted: 'KEY: "{{api_key}}"' })} codeClass="" />
                </span>
              </label>
            </div>
          {/each}
        </div>
      {/each}
    </div>

    <div class="mt-4 rounded-lg border border-(--border) bg-(--bg-secondary)">
      <button
                aria-expanded={showPlaceholders}
        onclick={() => (showPlaceholders = !showPlaceholders)}
        class="w-full flex items-center justify-between px-3 py-2 text-xs text-(--text-secondary) hover:text-(--text-primary)"
      >
        <span>{m.client_prof_placeholders({ count: placeholders.length })}</span>
        <span>{showPlaceholders ? '−' : '+'}</span>
      </button>
      {#if showPlaceholders}
        <div class="px-3 pb-3 grid grid-cols-1 md:grid-cols-2 gap-x-4 gap-y-1 max-h-64 overflow-y-auto">
          {#each placeholders as ph (ph.name)}
            <div class="text-[11px] flex items-baseline gap-2 min-w-0">
              <code class="text-(--accent) shrink-0">
                {ph.kind === 'list' ? `{{#each ${ph.name}}}` : `{{${ph.name}}}`}
              </code>
              <span class="text-(--text-tertiary) truncate">
                {ph.kind === 'list' ? (ph.item_keys ?? []).join(', ') : (ph.sample ?? '')}
              </span>
            </div>
          {/each}
        </div>
      {/if}
    </div>

    {#if preview}
      <div class="mt-4 space-y-3">
        <span class="block text-xs font-semibold text-(--text-primary) uppercase tracking-wider">{m.client_prof_preview()}</span>
        {#each preview.templates as pt, pi (pi)}
          <div class="rounded-lg border border-(--border) bg-(--bg-secondary) p-3 space-y-2">
            <div class="text-xs text-(--text-secondary)">
              {pt.title}{#if pt.filename}<code class="ml-2 text-(--text-tertiary)">{pt.filename}</code>{/if}
            </div>
            <pre class="text-[11px] text-(--text-primary) font-mono overflow-x-auto whitespace-pre">{pt.body}</pre>
            {#each pt.companions as pc, ci (ci)}
              <div class="text-xs text-(--text-secondary) pt-2 border-t border-(--border)">
                {pc.title}{#if pc.filename}<code class="ml-2 text-(--text-tertiary)">{pc.filename}</code>{/if}
              </div>
              <pre class="text-[11px] text-(--text-primary) font-mono overflow-x-auto whitespace-pre">{pc.body}</pre>
            {/each}
          </div>
        {/each}
      </div>
    {/if}

    <div class="flex justify-end gap-2 mt-4">
      <button
        onclick={() => (isEdit ? cancelEdit() : cancelAdd())}
        class="px-4 py-1.5 bg-(--bg-secondary) border border-(--border) rounded-lg text-(--text-primary) text-xs font-medium"
      >{m.common_cancel()}</button>
      <button
        onclick={runPreview}
        disabled={previewing}
        class="px-4 py-1.5 bg-(--bg-secondary) border border-(--border) rounded-lg text-(--text-primary) text-xs font-medium disabled:opacity-50"
        title={m.client_prof_preview_hint()}
      >{previewing ? m.client_prof_rendering() : m.client_prof_preview()}</button>
      <button
        onclick={save}
        disabled={saving}
        class="px-4 py-1.5 bg-(--accent) hover:bg-(--accent-hover) rounded-lg text-(--accent-fg) text-xs font-medium disabled:opacity-50"
      >{saving ? m.common_saving() : isEdit ? m.common_save() : m.common_create()}</button>
    </div>
  </div>
{/snippet}

<ConfirmDialog
  open={confirmDelete.open}
  title={m.client_prof_delete_title()}
  message={confirmDelete.profile
    ? confirmDelete.profile.builtin
      ? m.client_prof_delete_builtin({ name: confirmDelete.profile.label })
      : m.client_prof_delete_custom({ name: confirmDelete.profile.label })
    : ''}
  confirmLabel={m.common_delete()}
  destructive
  onconfirm={performDelete}
  oncancel={() => (confirmDelete = { open: false, profile: null })}
/>

<ConfirmDialog
  open={form.confirmOpen}
  title={m.common_discard_title()}
  message={m.client_prof_discard_body()}
  confirmLabel={m.common_discard()}
  cancelLabel={m.common_keep_editing()}
  destructive
  onconfirm={form.acceptDiscard}
  oncancel={form.rejectDiscard}
/>

<Modal open={resetModalOpen} title={m.client_prof_reset_title()} onclose={() => (resetModalOpen = false)}>
  <div class="py-2 space-y-3 text-sm">
    <p>{m.client_prof_reset_intro()}</p>
    <ul class="list-disc pl-5 text-(--text-secondary) space-y-1 text-xs">
      <li>{m.client_prof_reset_kept()}</li>
      <li>{m.client_prof_reset_edits()}</li>
      <li>{m.client_prof_reset_deleted()}</li>
    </ul>
  </div>
  {#snippet footer()}
    <div class="flex items-center justify-end gap-2">
      <button type="button" onclick={() => (resetModalOpen = false)}
        class="px-4 py-2 text-sm border border-(--border) rounded-lg hover:bg-(--bg-elevated) transition-colors">{m.common_cancel()}</button>
      <button type="button" onclick={runReset} disabled={resetRunning}
        class="px-4 py-2 bg-(--error)/90 text-(--error-fg) text-sm rounded-lg hover:bg-(--error) disabled:opacity-50 transition-colors">
        {resetRunning ? m.client_prof_resetting() : m.client_prof_reset_title()}
      </button>
    </div>
  {/snippet}
</Modal>
