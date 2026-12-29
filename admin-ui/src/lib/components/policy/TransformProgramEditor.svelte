<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import type { TransformProgram } from '#lib/api-types.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { profileLists } from '#lib/scope.svelte.js';
  import Modal from '#lib/components/Modal.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';

  interface Props {
    open: boolean;
    /** Edit target; null/undefined = create a new program. */
    program?: TransformProgram | null;
    /** Scope a newly-created program (and lock it, with `lockProfile`) to this
     *  transform profile — `''` for the shared baseline. */
    profileId?: string;
    /** Phase for a newly-created program ('request' | 'response'). */
    defaultPhase?: string;
    /** Hide the profile-scope picker — the scope is fixed by the drill-down. */
    lockProfile?: boolean;
    onclose: () => void;
    /** Notified after a successful save (reload the caller's program list). */
    onsaved: () => void;
  }

  let { open, program = null, profileId = '', defaultPhase = 'request', lockProfile = false, onclose, onsaved }: Props = $props();

  let formName = $state('');
  let formDescription = $state('');
  let formSource = $state('def transform(ctx):\n    return ctx\n'); // i18n-ok: code
  let formPhase = $state('request');
  let formScope = $state('global');
  let formPriority = $state(100);
  let formEnabled = $state(false);
  let formModelFilter = $state('');
  let formAppFilter = $state('');
  let formTriggerRegex = $state('');
  let formMatchMode = $state<'full' | 'span'>('full');
  // Transform profile scope: `''` = shared (baseline); otherwise a profile id.
  let formProfileId = $state('');
  const formSpanNeedsTrigger = $derived(formMatchMode === 'span' && !formTriggerRegex.trim());
  let validationResult = $state<{ valid: boolean; error?: string } | null>(null);
  let validating = $state(false);
  let saving = $state(false);

  const editing = $derived(!!program);

  function seed() {
    validationResult = null;
    if (program) {
      formName = program.name;
      formDescription = program.description || '';
      formSource = program.source;
      formPhase = program.phase || 'request';
      formScope = program.scope || 'global';
      formPriority = program.priority ?? 100;
      formEnabled = program.enabled;
      formModelFilter = program.model_filter || '';
      formAppFilter = program.app_filter || '';
      formTriggerRegex = program.trigger_regex || '';
      formMatchMode = program.match_mode === 'span' ? 'span' : 'full';
      formProfileId = program.profile_id ?? '';
    } else {
      formName = '';
      formDescription = '';
      formSource = 'def transform(ctx):\n    return ctx\n'; // i18n-ok: code
      formPhase = defaultPhase;
      formScope = 'global';
      formPriority = 100;
      formEnabled = false;
      formModelFilter = '';
      formAppFilter = '';
      formTriggerRegex = '';
      formMatchMode = 'full';
      formProfileId = profileId;
    }
  }

  // Seed the form when the modal opens (not on every reactive tick while open).
  let wasOpen = $state(false);
  $effect(() => {
    if (open && !wasOpen) seed();
    wasOpen = open;
  });

  let validateTimer: ReturnType<typeof setTimeout> | null = null;
  function onSourceChange() {
    validationResult = null;
    clearTimeout(validateTimer ?? undefined);
    validateTimer = setTimeout(async () => {
      validating = true;
      const { data, error: err } = await adminApi.POST('/api/v1/admin/transforms/programs/actions/validate', {
        body: { source: formSource },
      });
      if (err) {
        validationResult = { valid: false, error: extractError(err, m.transform_validation_failed()) };
      } else if (data) {
        validationResult = data as { valid: boolean; error?: string };
      }
      validating = false;
    }, 500);
  }

  let saveError = $state<string | null>(null);

  async function save() {
    saving = true;
    saveError = null;
    const body = {
      name: formName,
      // The form shows every field, so an emptied one means "none": `null` clears it.
      description: formDescription || null,
      source: formSource,
      phase: formPhase,
      scope: formScope,
      priority: formPriority,
      enabled: formEnabled,
      model_filter: formModelFilter || null,
      app_filter: formAppFilter || null,
      trigger_regex: formTriggerRegex || null,
      match_mode: formMatchMode,
      // Tri-state PATCH: an id sets the profile, null makes it shared.
      profile_id: formProfileId || null,
    };
    let err;
    if (program) {
      const res = await adminApi.PATCH('/api/v1/admin/transforms/programs/{id}', {
        params: { path: { id: program.id } },
        body,
      });
      err = res.error;
    } else {
      const res = await adminApi.POST('/api/v1/admin/transforms/programs', { body });
      err = res.error;
    }
    saving = false;
    if (err) {
      saveError = extractError(err, m.transform_save_failed());
      return;
    }
    onsaved();
    onclose();
  }
</script>

<Modal {open} title={editing ? m.transform_edit() : m.transform_create()} {onclose} maxWidth="max-w-3xl">
  <div class="space-y-4">
    <FormError message={saveError} />
    <div>
      <label class="block text-sm text-(--text-secondary) mb-1">{m.common_name()}
        <input bind:value={formName} class="w-full px-3 py-2 rounded-lg bg-(--bg-primary) border border-(--border) text-(--text-primary) text-sm" placeholder={m.transform_eg_name()} />
      </label>
    </div>

    <div>
      <label class="block text-sm text-(--text-secondary) mb-1">{m.common_description()}
        <textarea bind:value={formDescription} rows="3" class="w-full px-3 py-2 rounded-lg bg-(--bg-primary) border border-(--border) text-(--text-primary) text-sm resize-y" placeholder={m.transform_description_placeholder()}></textarea>
      </label>
    </div>

    <div class="flex gap-4">
      <div class="flex-1">
        <label class="block text-sm text-(--text-secondary) mb-1">{m.tool_rule_scope()}
          <SelectInput bind:value={formScope}>
            <option value="global">{m.transform_scope_global()}</option>
            {#if formPhase === 'response'}
              <option value="text">{m.transform_scope_text()}</option>
              <option value="tool">{m.common_tool()}</option>
              <option value="thinking">{m.transform_scope_thinking()}</option>
            {:else}
              <option value="system_prompt">{m.transform_scope_system_prompt()}</option>
              <option value="messages">{m.transform_scope_messages()}</option>
              <option value="tools">{m.common_tools()}</option>
            {/if}
          </SelectInput>
        </label>
      </div>
      <div class="w-28">
        <label class="block text-sm text-(--text-secondary) mb-1">{m.common_priority()}
          <input type="number" bind:value={formPriority} class="w-full px-3 py-2 rounded-lg bg-(--bg-primary) border border-(--border) text-(--text-primary) text-sm" />
        </label>
      </div>
      <div class="flex items-end pb-1">
        <label class="flex items-center gap-2 text-sm text-(--text-secondary)">
          <input type="checkbox" bind:checked={formEnabled} class="rounded-sm" />
          {m.common_enabled()}
        </label>
      </div>
    </div>

    <div class="flex gap-4">
      <div class="flex-1">
        <label class="block text-sm text-(--text-secondary) mb-1">{m.transform_model_filter()}
          <input bind:value={formModelFilter} class="w-full px-3 py-2 rounded-lg bg-(--bg-primary) border border-(--border) text-(--text-primary) text-sm" placeholder={m.transform_eg_models()} />
        </label>
      </div>
      <div class="flex-1">
        <label class="block text-sm text-(--text-secondary) mb-1">{m.transform_app_filter()}
          <input bind:value={formAppFilter} class="w-full px-3 py-2 rounded-lg bg-(--bg-primary) border border-(--border) text-(--text-primary) text-sm" placeholder={m.transform_eg_apps()} />
        </label>
      </div>
    </div>

    {#if !lockProfile}
      <div>
        <label class="block text-sm text-(--text-secondary) mb-1">{m.transform_profile_scope()}
          <SelectInput bind:value={formProfileId}>
            <option value="">{m.transform_shared_option()}</option>
            {#each profileLists.transform as p (p.id)}
              <option value={p.id}>{p.is_default ? m.transform_default_profile({ name: p.name }) : p.name}</option>
            {/each}
          </SelectInput>
        </label>
        <p class="mt-1 text-xs text-(--text-secondary)">
          {m.transform_shared_help()}
        </p>
      </div>
    {/if}

    <div>
      <label class="block text-sm text-(--text-secondary) mb-1">{m.transform_execution()}
        <SelectInput bind:value={formMatchMode}>
          <option value="full">{m.transform_full()}</option>
          <option value="span">{m.transform_span()}</option>
        </SelectInput>
      </label>
      <p class="mt-1 text-xs text-(--text-secondary)">
        {#if formMatchMode === 'span'}
          <RichText text={m.transform_span_short()} />
        {:else}
          <RichText text={m.transform_full_short()} />
        {/if}
      </p>
    </div>

    <div>
      <label class="block text-sm text-(--text-secondary) mb-1">
        {formMatchMode === 'span' ? m.transform_match_pattern() : m.transform_trigger_regex()}
        {#if formMatchMode === 'span'}<span class="text-(--error)">*</span>{/if}
        <input
          bind:value={formTriggerRegex}
          class="w-full px-3 py-2 rounded-lg bg-(--bg-primary) border border-(--border) text-(--text-primary) text-sm font-mono"
          placeholder={formMatchMode === 'span'
            ? m.transform_pattern_required()
            : m.transform_trigger_eg()}
        />
      </label>
      {#if formSpanNeedsTrigger}
        <p class="mt-1 text-xs text-(--error)">{m.transform_span_needs()}</p>
      {/if}
    </div>

    <div>
      <div class="flex items-center justify-between mb-1">
        <label for="script-source" class="text-sm text-(--text-secondary)">{m.transform_source()}</label>
        <div class="flex items-center gap-2">
          {#if validating}
            <span class="text-xs text-(--text-secondary)">{m.transform_validating()}</span>
          {:else if validationResult?.valid}
            <span class="text-xs text-(--success)">{m.transform_valid()}</span>
          {/if}
        </div>
      </div>
      <textarea
        id="script-source"
        bind:value={formSource}
        oninput={onSourceChange}
        class="w-full h-64 px-3 py-2 rounded-lg bg-(--bg-primary) border border-(--border) text-(--text-primary) text-sm font-mono resize-y"
        spellcheck="false"
      ></textarea>
      <FormError message={validationResult?.valid === false ? validationResult.error : null} class="mt-2" />
    </div>

    <div class="flex justify-end gap-3">
      <button onclick={onclose} class="px-4 py-2 text-sm text-(--text-secondary) hover:text-(--text-primary)">{m.common_cancel()}</button>
      <button
        onclick={save}
        disabled={saving || !formName || !formSource || formSpanNeedsTrigger}
        class="btn-primary"
      >
        {saving ? m.common_saving() : (editing ? m.transform_update() : m.common_create())}
      </button>
    </div>
  </div>
</Modal>
