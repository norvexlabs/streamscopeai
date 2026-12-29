<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import type { components } from '#lib/generated/api-types.js';

  type FieldProfile = components['schemas']['FieldProfile'];
  type Normalizer = components['schemas']['Normalizer'];
  type ToolIdEntry = components['schemas']['ToolIdEntry'];
  type KnownServerToolType = components['schemas']['KnownServerToolType'];

  interface Props {
    open: boolean;
    initial: FieldProfile | null;
    onclose: () => void;
    onsaved: (profile: FieldProfile) => void;
  }

  let { open, initial, onclose, onsaved }: Props = $props();

  // ── Form state ───────────────────────────────────────────────────────
  let idField = $state('');
  let description = $state('');
  let source = $state('');
  let toolId = $state('');
  let toolPattern = $state('');
  let appFilter = $state('');
  let mcpServer = $state('');
  let serverType = $state('');
  let field = $state('');
  let wireField = $state('');
  let normalizer = $state<Normalizer>('raw');
  let priority = $state(100);

  let saving = $state(false);
  let error = $state<string | null>(null);
  let isEdit = $derived(!!initial?.id);
  let toolIds = $state<ToolIdEntry[]>([]);
  let knownServerTypes = $state<KnownServerToolType[]>([]);
  let scopeKind = $state<'generic' | 'app' | 'mcp' | 'server'>('generic');

  // Unsaved-changes guard: snapshot the form state once it's seeded from
  // `initial`, then derive `dirty` by comparing current field values to the
  // snapshot. Pair with FormModal (which wires the confirmDiscard hook to
  // Esc / backdrop / Cancel); `useDirtyForm` also catches sidebar navigation
  // away from the form. Snapshot is null while the modal is closed.
  const form = useDirtyForm();
  let snapshot = $state<string | null>(null);
  function fieldSignature() {
    return JSON.stringify([idField, description, source, toolId, toolPattern, appFilter, mcpServer, serverType, field, wireField, normalizer, priority, scopeKind]);
  }

  // Reset form whenever the modal is (re-)opened so create/edit toggles
  // start clean and previous-modal state doesn't bleed across opens.
  $effect(() => {
    if (!open) {
      snapshot = null;
      return;
    }
    error = null;
    idField = initial?.id ?? '';
    description = initial?.description ?? '';
    source = initial?.source ?? '';
    toolId = initial?.tool_id ?? '';
    toolPattern = initial?.tool_pattern ?? '';
    appFilter = initial?.app_filter ?? '';
    mcpServer = initial?.mcp_server ?? '';
    serverType = initial?.server_type ?? '';
    field = initial?.field ?? '';
    wireField = initial?.wire_field ?? '';
    normalizer = initial?.normalizer ?? 'raw';
    priority = initial?.priority ?? 100;
    // Precedence mirrors the Rust `ServerType > Mcp > App > Generic` resolution
    // (see `crates/streamscope-core/src/config/risk.rs::resolve_tool_id_for_definition`).
    if (initial?.server_type) scopeKind = 'server';
    else if (initial?.mcp_server) scopeKind = 'mcp';
    else if (initial?.app_filter) scopeKind = 'app';
    else scopeKind = 'generic';
    // Capture the baseline AFTER all writes settle so the comparison effect
    // doesn't see a transient mid-seed state as "dirty".
    queueMicrotask(() => {
      snapshot = fieldSignature();
      form.markClean();
    });
  });

  // Derive dirty by comparing current field values to the post-seed snapshot.
  $effect(() => {
    if (!open || snapshot === null) return;
    if (fieldSignature() !== snapshot) form.markDirty();
    else form.markClean();
  });

  // Load tool_id taxonomy + known server-type tags once when first opened.
  // Both lists ship from the Rust admin API so the UI doesn't drift when a
  // new variant lands in `crates/streamscope-core/src/config/risk.rs`.
  $effect(() => {
    if (!open) return;
    if (toolIds.length === 0) {
      void (async () => {
        const { data } = await adminApi.GET('/api/v1/admin/tool-ids');
        if (data?.tool_ids) toolIds = data.tool_ids;
      })();
    }
    if (knownServerTypes.length === 0) {
      void (async () => {
        const { data } = await adminApi.GET(
          '/api/v1/admin/tool-field-profiles/known-server-types',
        );
        if (data?.server_types) knownServerTypes = data.server_types;
      })();
    }
  });

  async function save() {
    if (!toolId.trim() || !toolPattern.trim() || !field.trim()) {
      error = m.field_profile_required();
      return;
    }
    if (scopeKind === 'app' && !appFilter.trim()) {
      error = m.field_profile_app_required();
      return;
    }
    if (scopeKind === 'mcp' && !mcpServer.trim()) {
      error = m.field_profile_mcp_required();
      return;
    }
    if (scopeKind === 'server' && !serverType.trim()) {
      error = m.field_profile_server_required();
      return;
    }
    saving = true;
    error = null;
    try {
      const baseBody = {
        description: description || null,
        source: source || null,
        tool_id: toolId,
        tool_pattern: toolPattern,
        app_filter: scopeKind === 'app' ? appFilter : null,
        mcp_server: scopeKind === 'mcp' ? mcpServer : null,
        server_type: scopeKind === 'server' ? serverType : null,
        field,
        wire_field: wireField || null,
        normalizer,
        priority,
      };
      if (isEdit) {
        const { data, error: err } = await adminApi.PATCH('/api/v1/admin/tool-field-profiles/{id}', {
          params: { path: { id: initial!.id! } },
          body: baseBody,
        });
        if (err) {
          error = extractError(err, m.field_profile_save_failed());
          return;
        }
        if (data) {
          form.markClean();
          onsaved(data);
          onclose();
        }
      } else {
        const { data, error: err } = await adminApi.POST('/api/v1/admin/tool-field-profiles', {
          body: {
            id: idField || undefined,
            ...baseBody,
            // POST omits null scope fields entirely (server treats absent as None).
            app_filter: scopeKind === 'app' ? appFilter : undefined,
            mcp_server: scopeKind === 'mcp' ? mcpServer : undefined,
            server_type: scopeKind === 'server' ? serverType : undefined,
            wire_field: wireField || undefined,
          },
        });
        if (err) {
          error = extractError(err, m.field_profile_create_failed());
          return;
        }
        if (data) {
          form.markClean();
          onsaved(data);
          onclose();
        }
      }
    } finally {
      saving = false;
    }
  }
</script>

<FormModal
  {open}
  title={isEdit ? m.field_profile_edit() : m.field_profile_new()}
  {form}
  {error}
  {saving}
  saveLabel={isEdit ? m.common_save_changes() : m.field_profile_create()}
  {onclose}
  onsave={save}
>
  <FormField label={m.field_profile_id()} for="fp-id" help={m.field_profile_id_help()}>
    <TextInput id="fp-id" bind:value={idField} disabled={isEdit}
      placeholder={m.field_profile_id_placeholder()} />
  </FormField>

  <div class="grid grid-cols-2 gap-3">
    <FormField label={m.field_profile_tool_id()} for="fp-tool-id" help={m.field_profile_tool_id_help()}>
      <TextInput id="fp-tool-id" suggestions={toolIds.map((t) => ({ value: t.id, label: t.description }))} bind:value={toolId} placeholder={m.field_profile_eg_shell()} mono />
    </FormField>
    <FormField label={m.field_profile_pattern()} for="fp-pattern" help={m.field_profile_pattern_help()}>
      <TextInput id="fp-pattern" bind:value={toolPattern} placeholder={m.field_profile_eg_bash()} mono />
    </FormField>
  </div>

  <FormField label={m.tool_rule_scope()}>
    <div class="flex items-center gap-3 text-xs flex-wrap">
      <label><input type="radio" bind:group={scopeKind} value="generic" /> {m.field_profile_scope_generic()}</label>
      <label><input type="radio" bind:group={scopeKind} value="app" /> {m.field_profile_scope_app()}</label>
      <label><input type="radio" bind:group={scopeKind} value="mcp" /> {m.field_profile_scope_mcp()}</label>
      <label><input type="radio" bind:group={scopeKind} value="server" /> {m.field_profile_scope_server()}</label>
    </div>
    {#if scopeKind === 'app'}
      <div class="mt-2"><TextInput bind:value={appFilter} placeholder={m.field_profile_eg_app()} mono /></div>
      <p class="text-[10px] text-(--text-secondary) mt-1"><RichText text={m.field_profile_app_help()} /></p>
    {/if}
    {#if scopeKind === 'mcp'}
      <div class="mt-2"><TextInput bind:value={mcpServer} placeholder={m.field_profile_eg_mcp()} mono /></div>
      <p class="text-[10px] text-(--text-secondary) mt-1"><RichText text={m.field_profile_mcp_help()} /></p>
    {/if}
    {#if scopeKind === 'server'}
      <div class="mt-2"><TextInput id="fp-server-type" suggestions={knownServerTypes.map((k) => ({ value: k.server_type, label: k.label }))} bind:value={serverType} placeholder={m.field_profile_eg_server()} mono /></div>
      <p class="text-[10px] text-(--text-secondary) mt-1">
        <RichText text={m.field_profile_server_help()} />
      </p>
    {/if}
  </FormField>

  <div class="grid grid-cols-2 gap-3">
    <FormField label={m.field_profile_canonical()} for="fp-field">
      <TextInput id="fp-field" bind:value={field} placeholder={m.field_profile_eg_path()} mono />
      {#snippet help()}<RichText text={m.field_profile_canonical_help()} />{/snippet}
    </FormField>
    <FormField label={m.field_profile_wire()} for="fp-wire">
      {#snippet hint()}<span class="text-[10px] normal-case opacity-60">{m.common_optional_suffix()}</span>{/snippet}
      <TextInput id="fp-wire" bind:value={wireField} placeholder={m.field_profile_wire_placeholder()} mono />
      {#snippet help()}<RichText text={m.field_profile_wire_help()} />{/snippet}
    </FormField>
  </div>

  <div class="grid grid-cols-2 gap-3">
    <FormField label={m.field_profile_normaliser()} for="fp-norm">
      <SelectInput id="fp-norm" bind:value={normalizer}>
        <option value="shell">{m.field_profile_norm_shell()}</option>
        <option value="url">{m.field_profile_norm_url()}</option>
        <option value="sql">{m.field_profile_norm_sql()}</option>
        <option value="path">{m.field_profile_norm_path()}</option>
        <option value="patch">{m.field_profile_norm_patch()}</option>
        <option value="raw">{m.field_profile_norm_raw()}</option>
      </SelectInput>
    </FormField>
    <FormField label={m.common_priority()} for="fp-prio" help={m.field_profile_priority_help()}>
      <NumberInput id="fp-prio" bind:value={priority} />
    </FormField>
  </div>

  <FormField label={m.field_profile_source()} for="fp-src" help={m.field_profile_source_help()}>
    <TextInput id="fp-src" bind:value={source} placeholder={m.field_profile_eg_source()} />
  </FormField>

  <FormField label={m.common_description()} for="fp-desc">
    <TextInput id="fp-desc" bind:value={description} placeholder={m.field_profile_description_placeholder()} />
  </FormField>
</FormModal>
