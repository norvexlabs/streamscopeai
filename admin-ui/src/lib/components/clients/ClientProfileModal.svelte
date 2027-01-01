<script lang="ts">
  // One client profile: what it is, and the templates written on a member's machine.
  import { onMount, tick } from 'svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { API_FORMATS } from '#lib/constants.js';
  import type { components } from '#lib/generated/api-types.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { m } from '#lib/paraglide/messages.js';
  import { toast } from '#lib/toast.svelte.js';
  import Icon from '#lib/components/Icon.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextArea from '#lib/components/forms/TextArea.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';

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

  interface Props {
    /** The profile to change; absent for a new one. */
    profile?: ClientProfile;
    onclose: () => void;
    onsaved: () => void;
  }
  let { profile, onclose, onsaved }: Props = $props();

  const uid = $props.id();
  const FORMATS: TemplateFormat[] = ['json', 'yaml', 'toml', 'shell', 'text'];
  const KINDS: TemplateKind[] = ['llm', 'mcp', 'combined', 'instructions'];
  const MCP_AUTH_MODES: McpAuthMode[] = ['static', 'spec_oauth'];
  const KEY_DELIVERY: KeyDelivery[] = ['config', 'environment'];
  const LOCAL_MCP: { value: LocalMcpForm; label: string }[] = [
    { value: 'none', label: m.client_tpl_local_none() },
    { value: 'config', label: m.client_tpl_local_config() },
    { value: 'project', label: m.client_tpl_local_project() },
  ];
  const MCP_DISABLED: { value: McpDisabledForm; label: string }[] = [
    { value: 'none', label: m.client_tpl_off_none() },
    { value: 'member', label: m.client_tpl_off_member() },
    { value: 'list', label: m.client_tpl_off_list() },
    { value: 'project', label: m.client_tpl_off_project() },
  ];
  const ID_PATTERN = /^[a-z0-9_-]+$/;

  const form = useDirtyForm();
  // svelte-ignore state_referenced_locally -- the dialog is made anew for each profile.
  const editing = !!profile;
  // svelte-ignore state_referenced_locally
  let draft = $state<ClientProfile>(profile ? copyOf(profile) : emptyDraft());
  let saving = $state(false);
  let error = $state('');
  let top = $state<HTMLElement | null>(null);

  let placeholders = $state<PlaceholderRef[]>([]);
  let placeholdersError = $state('');
  let showPlaceholders = $state(false);
  let preview = $state<ClientProfilePreview | null>(null);
  let previewing = $state(false);
  let previewError = $state('');

  function copyOf(p: ClientProfile): ClientProfile {
    const copy = JSON.parse(JSON.stringify(p)) as ClientProfile;
    // Left out of the wire when empty, and the form adds to the array in place.
    for (const t of copy.templates) t.companions ??= [];
    return copy;
  }

  function emptyDraft(): ClientProfile {
    return { id: '', label: '', homepage: '', builtin: false, supports_llm: false, supports_mcp: false, templates: [emptyTemplate()] };
  }

  function emptyTemplate(): ClientProfileTemplate {
    return { title: '', body: '', format: 'yaml', kind: 'llm', key_delivery: 'config', companions: [] };
  }

  function emptyCompanion(): CompanionTemplate {
    return { path: null, format: 'shell', title: '', instructions: '', body: '' };
  }

  /** The reference is served from the same dictionary save-time validation
   *  renders against, so it cannot drift from what the API will accept. */
  async function loadPlaceholders() {
    const { data, error: err } = await adminApi.GET('/api/v1/admin/client-profiles/placeholders', {});
    placeholdersError = err ? extractError(err) : '';
    if (data) placeholders = data.placeholders;
  }
  onMount(() => void loadPlaceholders());

  /** Set a template's local-MCP form. "Not written" is the field's absence,
   *  so a template that never declared one is saved as it was loaded. */
  function setLocalMcp(t: ClientProfileTemplate, value: string) {
    const picked = LOCAL_MCP.find((o) => o.value === value)?.value ?? 'none';
    if (picked === 'none') delete t.local_mcp;
    else t.local_mcp = picked;
    form.markDirty();
  }

  /** Set a template's off form. "Not written" is the field's absence, as for
   *  the local-MCP form. */
  function setMcpDisabled(t: ClientProfileTemplate, value: string) {
    const picked = MCP_DISABLED.find((o) => o.value === value)?.value ?? 'none';
    if (picked === 'none') delete t.mcp_disabled;
    else t.mcp_disabled = picked;
    form.markDirty();
  }

  /** Set the servers `ssai run` gives; empty is the field's absence. */
  function setRunMcp(t: ClientProfileTemplate, value: string) {
    if (value.trim()) t.run_mcp = value;
    else delete t.run_mcp;
    form.markDirty();
  }

  function addTemplate() {
    draft.templates.push(emptyTemplate());
    form.markDirty();
  }

  function removeTemplate(idx: number) {
    draft.templates.splice(idx, 1);
    form.markDirty();
  }

  function addCompanion(t: ClientProfileTemplate) {
    t.companions = [...(t.companions ?? []), emptyCompanion()];
    form.markDirty();
  }

  function removeCompanion(t: ClientProfileTemplate, idx: number) {
    t.companions = (t.companions ?? []).filter((_, i) => i !== idx);
    form.markDirty();
  }

  /** Why the draft cannot be saved as it stands. */
  const problem = $derived.by((): string => {
    if (!editing) {
      if (!draft.id.trim()) return m.client_prof_need_id();
      if (!ID_PATTERN.test(draft.id)) return m.client_prof_bad_id({ pattern: '^[a-z0-9_-]+$' });
    }
    if (!draft.label.trim()) return m.client_prof_need_label();
    for (const [i, t] of draft.templates.entries()) {
      if (!t.title.trim()) return m.client_tpl_need_title({ n: i + 1 });
      if (!t.body.trim()) return m.client_tpl_need_body({ n: i + 1 });
      for (const [j, c] of (t.companions ?? []).entries()) {
        if (!c.title.trim()) return m.client_tpl_companion_need_title({ n: i + 1, companion: j + 1 });
        if (!c.body.trim()) return m.client_tpl_companion_need_body({ n: i + 1, companion: j + 1 });
      }
    }
    return '';
  });

  /** Renders the draft through the identical code path save-time validation
   *  uses, so a clean preview IS a save that will pass. */
  async function runPreview() {
    previewing = true;
    const { data, error: err } = await adminApi.POST('/api/v1/admin/client-profiles/actions/preview', { body: draft });
    previewing = false;
    preview = data ?? null;
    previewError = err ? extractError(err, m.client_prof_err_preview()) : '';
  }

  /** Only what this form changed: another administrator's edit of another field stays. */
  function changes(): components['schemas']['UpdateClientProfile'] {
    if (!profile) return {};
    const before = copyOf(profile);
    const differs = (now: unknown, was: unknown) => JSON.stringify(now) !== JSON.stringify(was);
    return {
      label: draft.label === before.label ? undefined : draft.label,
      homepage: draft.homepage === before.homepage ? undefined : draft.homepage,
      supports_llm: draft.supports_llm === before.supports_llm ? undefined : draft.supports_llm,
      supports_mcp: draft.supports_mcp === before.supports_mcp ? undefined : draft.supports_mcp,
      launch_command: (draft.launch_command || null) === (before.launch_command || null) ? undefined : draft.launch_command || null,
      templates: differs(draft.templates, before.templates) ? draft.templates : undefined,
    };
  }

  async function save() {
    saving = true;
    error = '';
    const { data, error: err } = editing
      ? await adminApi.PATCH('/api/v1/admin/client-profiles/{id}', { params: { path: { id: draft.id } }, body: changes() })
      : await adminApi.POST('/api/v1/admin/client-profiles', { body: draft });
    saving = false;
    if (err) {
      error = extractError(err, m.client_prof_err_save());
      // The form is longer than the window: its error is at the top.
      await tick();
      top?.scrollIntoView({ block: 'center' });
      return;
    }
    form.markClean();
    toast.success(editing ? m.client_prof_saved({ name: data.label }) : m.client_prof_created({ name: data.label }));
    onsaved();
  }
</script>

<FormModal
  open
  title={profile ? m.client_prof_edit_title({ name: profile.label }) : m.client_prof_new_title()}
  {form}
  {saving}
  {error}
  saveLabel={editing ? m.common_save() : m.common_create()}
  saveDisabled={!!problem}
  saveDisabledHint={problem}
  maxWidth="max-w-4xl"
  {onclose}
  onsave={save}
>
  <div bind:this={top} class="grid grid-cols-1 gap-4 md:grid-cols-2">
    <FormField label={editing ? m.client_prof_id_read_only() : m.client_prof_id()} for="{uid}-id">
      <TextInput id="{uid}-id" bind:value={draft.id} oninput={form.markDirty} mono disabled={editing} placeholder={/* i18n-ok: an example id */ 'claude-code'} />
    </FormField>
    <FormField label={m.client_prof_label()} for="{uid}-label">
      <TextInput id="{uid}-label" bind:value={draft.label} oninput={form.markDirty} placeholder={/* i18n-ok: a product name */ 'Claude Code'} />
    </FormField>
    <FormField label={m.client_prof_homepage()} for="{uid}-homepage" class="md:col-span-2">
      <TextInput id="{uid}-homepage" bind:value={() => draft.homepage ?? '', (v) => (draft.homepage = v)} oninput={form.markDirty} placeholder="https://docs.example.com/clients/foo" />
    </FormField>
    <FormField label={m.client_prof_launch()} for="{uid}-launch" help={m.client_prof_launch_help()} class="md:col-span-2">
      <TextInput id="{uid}-launch" bind:value={() => draft.launch_command ?? '', (v) => (draft.launch_command = v || null)} oninput={form.markDirty} mono placeholder={/* i18n-ok: a command */ 'goose'} />
    </FormField>
    <ToggleSetting label={m.client_prof_supports_llm()} bind:value={draft.supports_llm} onValueChange={form.markDirty} />
    <ToggleSetting label={m.client_prof_supports_mcp()} bind:value={draft.supports_mcp} onValueChange={form.markDirty} />
  </div>

  <div class="flex items-center justify-between gap-3">
    <h4 class="text-sm font-semibold text-(--text-primary)">{m.client_prof_templates_heading({ count: draft.templates.length })}</h4>
    <button type="button" onclick={addTemplate} class="btn-secondary">{m.client_prof_add_template()}</button>
  </div>

  {#each draft.templates as t, i (i)}
    {const at = $derived(`${uid}-t${i}`)}
    {const mcp = $derived(t.kind === 'mcp' || t.kind === 'combined')}
    <div class="card space-y-4 p-4">
      <div class="flex items-center justify-between gap-3">
        <h5 class="text-sm font-medium text-(--text-primary)">{m.client_tpl_number({ n: i + 1 })}</h5>
        {#if draft.templates.length > 1}
          <button type="button" onclick={() => removeTemplate(i)} class="text-xs text-(--error-text) hover:underline">{m.common_remove()}</button>
        {/if}
      </div>
      <div class="grid grid-cols-1 gap-4 md:grid-cols-2">
        <FormField label={m.client_tpl_title()} for="{at}-title">
          <TextInput id="{at}-title" bind:value={t.title} oninput={form.markDirty} placeholder={m.client_tpl_title_example()} />
        </FormField>
        <FormField label={m.client_tpl_kind()} for="{at}-kind">
          <SelectInput id="{at}-kind" bind:value={t.kind} onchange={form.markDirty}>
            {#each KINDS as k (k)}<option value={k}>{k}</option>{/each}
          </SelectInput>
        </FormField>
        <FormField label={m.client_tpl_format()} for="{at}-format">
          <SelectInput id="{at}-format" bind:value={t.format} onchange={form.markDirty}>
            {#each FORMATS as f (f)}<option value={f}>{f}</option>{/each}
          </SelectInput>
        </FormField>
        <FormField label={m.client_tpl_filename()} for="{at}-filename">
          <TextInput id="{at}-filename" bind:value={() => t.filename ?? '', (v) => (t.filename = v || null)} oninput={form.markDirty} mono placeholder=".opencode.json" />
        </FormField>
        <FormField label={m.client_tpl_protocol()} for="{at}-protocol">
          <SelectInput id="{at}-protocol" bind:value={t.protocol} onchange={form.markDirty}>
            <option value={null}>--</option>
            {#each API_FORMATS as p (p.value)}<option value={p.value}>{p.label}</option>{/each}
          </SelectInput>
        </FormField>
        <FormField label={m.client_tpl_route_tag()} for="{at}-route">
          <TextInput id="{at}-route" bind:value={() => t.route_tag ?? '', (v) => (t.route_tag = v || null)} oninput={form.markDirty} placeholder={/* i18n-ok: an example tag */ 'claude-code'} />
        </FormField>
        <FormField label={m.client_tpl_project_filename()} for="{at}-project">
          <TextInput id="{at}-project" bind:value={() => t.project_filename ?? '', (v) => (t.project_filename = v || null)} oninput={form.markDirty} mono placeholder=".claude/settings.json" />
        </FormField>
        {#if mcp}
          <FormField label={m.client_tpl_mcp_auth()} for="{at}-auth">
            <SelectInput id="{at}-auth" bind:value={t.mcp_auth_mode} onchange={form.markDirty}>
              {#each MCP_AUTH_MODES as mode (mode)}<option value={mode}>{mode}</option>{/each}
            </SelectInput>
          </FormField>
        {/if}
        {#if t.kind !== 'mcp'}
          <FormField label={m.client_tpl_key_delivery()} for="{at}-key">
            <SelectInput id="{at}-key" bind:value={t.key_delivery} onchange={form.markDirty}>
              {#each KEY_DELIVERY as k (k)}<option value={k}>{k}</option>{/each}
            </SelectInput>
            {#snippet help()}
              <RichText text={m.client_tpl_key_delivery_config()} />
              <RichText text={m.client_tpl_key_delivery_env()} />
            {/snippet}
          </FormField>
        {/if}
        {#if mcp}
          <FormField label={m.client_tpl_local()} for="{at}-local">
            <SelectInput
              id="{at}-local"
              value={t.local_mcp ?? 'none'}
              onchange={(e) => setLocalMcp(t, e.currentTarget.value)}
              data-testid="template-local-mcp">
              {#each LOCAL_MCP as o (o.value)}<option value={o.value}>{o.label}</option>{/each}
            </SelectInput>
            {#snippet help()}
              <RichText text={m.client_tpl_local_help({ if_local: '{{#if local}}', each_server: '{{#each mcp_servers}}', value: '{{value}}', name: '{{name}}', quoted: '{{quoted value}}' })} />
              {#if (t.local_mcp ?? 'none') === 'none'}{m.client_tpl_local_none_help()}{/if}
            {/snippet}
          </FormField>
          <FormField label={m.client_tpl_off()} for="{at}-off">
            <SelectInput
              id="{at}-off"
              value={t.mcp_disabled ?? 'none'}
              onchange={(e) => setMcpDisabled(t, e.currentTarget.value)}
              data-testid="template-mcp-disabled">
              {#each MCP_DISABLED as o (o.value)}<option value={o.value}>{o.label}</option>{/each}
            </SelectInput>
            {#snippet help()}
              <RichText text={m.client_tpl_off_help({ each_server: '{{#each mcp_servers}}', unless: '{{#unless enabled}}' })} />
            {/snippet}
          </FormField>
        {/if}
      </div>
      <div data-testid="template-usable-as-tool">
        <ToggleSetting label={m.client_tpl_as_tool()} bind:value={() => t.usable_as_tool ?? false, (v) => (t.usable_as_tool = v)} onValueChange={form.markDirty} />
        <p class="mt-1 pl-6.5 text-xs text-(--text-secondary)"><RichText text={m.client_tpl_as_tool_help()} /></p>
      </div>
      <FormField label={m.client_tpl_instructions()} for="{at}-instructions">
        <TextArea id="{at}-instructions" bind:value={() => t.instructions ?? '', (v) => (t.instructions = v || null)} oninput={form.markDirty} />
      </FormField>
      <FormField label={m.client_tpl_body()} for="{at}-body">
        <TextArea id="{at}-body" bind:value={t.body} oninput={form.markDirty} rows={8} spellcheck="false" mono />
      </FormField>
      {#if mcp}
        <FormField label={m.client_tpl_run_mcp()} for="{at}-run-mcp">
          <TextArea id="{at}-run-mcp" bind:value={() => t.run_mcp ?? '', (v) => setRunMcp(t, v)} rows={4} spellcheck="false" mono />
          {#snippet help()}
            <RichText text={m.client_tpl_run_mcp_help({ servers: '{"mcpServers": {…}}', each_server: '{{#each mcp_servers}}' })} />
          {/snippet}
        </FormField>
      {/if}

      <div class="border-t border-(--border) pt-4">
        <div class="flex items-center justify-between gap-3">
          <h6 class="text-sm font-medium text-(--text-primary)">{m.client_tpl_companions({ count: (t.companions ?? []).length })}</h6>
          <button type="button" onclick={() => addCompanion(t)} class="text-xs text-(--accent) hover:underline">{m.client_tpl_add_companion()}</button>
        </div>
        <p class="mt-1 text-xs text-(--text-tertiary)"><RichText text={m.client_tpl_companions_help()} /></p>
      </div>
      {#each t.companions ?? [] as c, j (j)}
        {const by = $derived(`${at}-c${j}`)}
        <div class="space-y-4 border-l-2 border-(--border) pl-4">
          <div class="flex items-center justify-between gap-3">
            <span class="text-xs font-medium text-(--text-secondary)">{m.client_tpl_companion_number({ n: j + 1 })}</span>
            <button type="button" onclick={() => removeCompanion(t, j)} class="text-xs text-(--error-text) hover:underline">{m.common_remove()}</button>
          </div>
          <div class="grid grid-cols-1 gap-4 md:grid-cols-2">
            <FormField label={m.client_tpl_path()} for="{by}-path">
              <TextInput id="{by}-path" bind:value={() => c.path ?? '', (v) => (c.path = v || null)} oninput={form.markDirty} mono placeholder="~/.config/tool/secrets.yaml" />
            </FormField>
            <FormField label={m.client_tpl_project_path()} for="{by}-project">
              <TextInput id="{by}-project" bind:value={() => c.project_path ?? '', (v) => (c.project_path = v || null)} oninput={form.markDirty} mono placeholder=".mcp.json" />
            </FormField>
            <FormField label={m.client_tpl_title()} for="{by}-title">
              <TextInput id="{by}-title" bind:value={c.title} oninput={form.markDirty} placeholder={/* i18n-ok: a product name and a file */ 'Goose · secrets.yaml'} />
            </FormField>
            <FormField label={m.client_tpl_format()} for="{by}-format">
              <SelectInput id="{by}-format" bind:value={c.format} onchange={form.markDirty}>
                {#each FORMATS as f (f)}<option value={f}>{f}</option>{/each}
              </SelectInput>
            </FormField>
          </div>
          <FormField label={m.client_tpl_companion_instructions()} for="{by}-instructions">
            <TextArea id="{by}-instructions" bind:value={() => c.instructions ?? '', (v) => (c.instructions = v)} oninput={form.markDirty} />
          </FormField>
          <FormField label={m.client_tpl_body()} for="{by}-body">
            <TextArea id="{by}-body" bind:value={c.body} oninput={form.markDirty} rows={4} spellcheck="false" mono />
            {#snippet help()}
              <RichText text={m.client_tpl_splice_help({ bare: 'KEY: {{api_key}}', quoted: 'KEY: "{{api_key}}"' })} />
            {/snippet}
          </FormField>
        </div>
      {/each}
    </div>
  {/each}

  {#if placeholdersError}
    <ReadFailure title={m.client_prof_err_placeholders()} error={placeholdersError} onretry={() => void loadPlaceholders()} />
  {:else}
    <div class="card px-4 py-3">
      <button type="button" class="flex items-center gap-2 text-sm text-(--text-secondary) hover:text-(--text-primary)" aria-expanded={showPlaceholders} onclick={() => (showPlaceholders = !showPlaceholders)}>
        <span class={['transition-transform', showPlaceholders && 'rotate-90']}><Icon name="chevronRight" size="xs" color="currentColor" /></span>
        {m.client_prof_placeholders({ count: placeholders.length })}
      </button>
      {#if showPlaceholders}
        <dl class="mt-3 grid max-h-64 grid-cols-1 gap-x-4 gap-y-1 overflow-y-auto text-xs md:grid-cols-2">
          {#each placeholders as ph (ph.name)}
            <div class="flex min-w-0 items-baseline gap-2">
              <dt class="shrink-0"><code class="text-(--accent)">{ph.kind === 'list' ? `{{#each ${ph.name}}}` : `{{${ph.name}}}`}</code></dt>
              <dd class="truncate text-(--text-tertiary)">{ph.kind === 'list' ? (ph.item_keys ?? []).join(', ') : (ph.sample ?? '')}</dd>
            </div>
          {/each}
        </dl>
      {/if}
    </div>
  {/if}

  <div class="flex flex-wrap items-center gap-3">
    <button type="button" onclick={runPreview} disabled={previewing || !!problem} title={problem || m.client_prof_preview_hint()} class="btn-secondary">
      {previewing ? m.client_prof_rendering() : m.client_prof_preview()}
    </button>
    {#if problem && form.dirty}<span role="status" class="text-xs text-(--text-secondary)">{problem}</span>{/if}
  </div>
  <FormError message={previewError} />
  {#each preview?.templates ?? [] as pt, pi (pi)}
    <div class="card space-y-2 p-4">
      <p class="text-xs text-(--text-secondary)">{pt.title}{#if pt.filename}<code class="ml-2 text-(--text-tertiary)">{pt.filename}</code>{/if}</p>
      <pre class="overflow-x-auto font-mono text-xs whitespace-pre text-(--text-primary)">{pt.body}</pre>
      {#each pt.companions as pc, ci (ci)}
        <p class="border-t border-(--border) pt-2 text-xs text-(--text-secondary)">{pc.title}{#if pc.filename}<code class="ml-2 text-(--text-tertiary)">{pc.filename}</code>{/if}</p>
        <pre class="overflow-x-auto font-mono text-xs whitespace-pre text-(--text-primary)">{pc.body}</pre>
      {/each}
    </div>
  {/each}
</FormModal>
