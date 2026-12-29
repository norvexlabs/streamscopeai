<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  import Callout from '#lib/components/Callout.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import { goto } from '$app/navigation';
  import { thref } from '#lib/tenant.js';
  import type { PageProps } from './$types';

  let { params }: PageProps = $props();

  let slug = $derived(params.slug);
  import type { TransformProgram } from '#lib/api-types.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import { scopeColor, filterChipColor } from '#lib/colormaps/transforms.js';
  import { transformScopeLabel } from '#lib/transformScopes.js';

  let program = $state<TransformProgram | null>(null);
  let loading = $state(true);
  let saving = $state(false);
  let error = $state('');
  let success = $state('');
  let confirmDelete = $state(false);

  // Editor state
  let name = $state('');
  let description = $state('');
  let scope = $state('global');
  let priority = $state(100);
  let enabled = $state(false);
  let source = $state('');
  let modelFilter = $state('');
  let appFilter = $state('');
  let triggerRegex = $state('');
  let matchMode = $state<'full' | 'span'>('full');

  // Span mode uses trigger_regex as the per-match finder, so it is required.
  const spanNeedsTrigger = $derived(matchMode === 'span' && !triggerRegex.trim());

  // Validation
  let validationStatus = $state<'idle' | 'checking' | 'valid' | 'invalid'>('idle');
  let validationError = $state('');
  let validationTimer: ReturnType<typeof setTimeout> | null = null;

  // Test panel
  let showTestPanel = $state(false);
  // i18n-ok: an example of a request
  let testContext = $state(`{
  "system_prompt": "You are a helpful assistant.",
  "messages": [
    {"role": "user", "content": "Hello, how are you?"},
    {"role": "assistant", "content": "I'm doing well, thanks!"},
    {"role": "user", "content": "What is 2+2?"}
  ],
  "tools": [],
  "model": "gpt-4o",
  "user_id": "test-user",
  "app_id": null,
  "api_version": "chat_completions",
  "metadata": {}
}`);
  let testResult = $state<unknown>(null);
  let testError = $state('');
  let testing = $state(false);

  const id = $derived(params.id);

  async function load() {
    loading = true;
    error = '';
    const { data: prog, error: err } = await adminApi.GET('/api/v1/admin/transforms/programs/{id}', {
      params: { path: { id } },
    });
    if (err) {
      error = extractError(err, m.transform_load_failed());
    } else if (prog) {
      program = prog;
      name = prog.name;
      description = prog.description || '';
      scope = prog.scope || 'global';
      priority = prog.priority ?? 100;
      enabled = prog.enabled;
      source = prog.source;
      modelFilter = prog.model_filter || '';
      appFilter = prog.app_filter || '';
      triggerRegex = prog.trigger_regex || '';
      matchMode = prog.match_mode === 'span' ? 'span' : 'full';
    }
    loading = false;
  }

  $effect(() => {
    void id;
    load();
  });

  function onSourceChange() {
    validationStatus = 'checking';
    if (validationTimer) clearTimeout(validationTimer);
    validationTimer = setTimeout(async () => {
      const { data: res, error: err } = await adminApi.POST('/api/v1/admin/transforms/programs/actions/validate', {
        body: { source },
      });
      if (err) {
        validationStatus = 'idle';
      } else if (res?.valid) {
        validationStatus = 'valid';
        validationError = '';
      } else {
        validationStatus = 'invalid';
        validationError = res?.error || m.common_unknown_error();
      }
    }, 500);
  }

  async function save() {
    saving = true;
    error = '';
    success = '';
    const { error: err } = await adminApi.PATCH('/api/v1/admin/transforms/programs/{id}', {
      params: { path: { id } },
      body: { name, description, scope, priority, enabled, source, model_filter: modelFilter, app_filter: appFilter, trigger_regex: triggerRegex, match_mode: matchMode },
    });
    if (err) {
      error = extractError(err, m.transform_save_failed());
    } else {
      success = m.transform_saved();
      const { data: prog } = await adminApi.GET('/api/v1/admin/transforms/programs/{id}', {
        params: { path: { id } },
      });
      if (prog) program = prog;
      setTimeout(() => (success = ''), 3000);
    }
    saving = false;
  }

  async function handleDelete() {
    confirmDelete = false;
    const { error: err } = await adminApi.DELETE('/api/v1/admin/transforms/programs/{id}', {
      params: { path: { id } },
    });
    if (err) {
      error = extractError(err, m.transform_delete_failed());
    } else {
      goto(thref(slug, '/transforms'));
    }
  }

  async function runTest() {
    testing = true;
    testResult = null;
    testError = '';
    try {
      const ctx = JSON.parse(testContext);
      const { data: res, error: err } = await adminApi.POST('/api/v1/admin/transforms/programs/actions/test', {
        body: { source, context: ctx, match_mode: matchMode, trigger_regex: triggerRegex },
      });
      if (err) {
        testError = extractError(err, m.common_test_failed());
      } else if (res?.success) {
        testResult = res.result;
      } else {
        testError = res?.error || m.common_test_failed();
      }
    } catch (e: unknown) {
      testError = e instanceof Error ? e.message : String(e);
    } finally {
      testing = false;
    }
  }
</script>

<svelte:head>
  <title>{name || m.transform_page_title()} - Streamscope AI</title>
</svelte:head>

{#if loading}
  <div class="flex items-center justify-center py-20">
    <div class="animate-spin rounded-full h-8 w-8 border-b-2 border-(--accent)"></div>
  </div>
{:else if error && !program}
  <Callout severity="error" title={error} />
{:else if program}
  <div class="space-y-6 max-w-5xl">
    <!-- Header -->
    <div class="flex items-center justify-between">
      <div class="flex items-center gap-3">
        <a
          href={thref(slug, '/transforms')}
          aria-label={m.transform_back()}
          class="p-2 rounded-lg text-(--text-secondary) hover:text-(--text-primary) hover:bg-(--bg-elevated) transition-colors"
        >
          <Icon name="chevronLeft" tone="neutral" />
        </a>
        <div>
          <h1 class="text-xl font-bold text-(--text-primary)">{program.name}</h1>
          <p class="text-sm text-(--text-secondary) flex items-center gap-2 flex-wrap">
            {m.transform_version({ version: program.version })} &middot;
            <TagBadge color={scopeColor(program.scope)} class="text-xs">{transformScopeLabel(program.scope)}</TagBadge>
            &middot; {m.transform_priority({ priority: program.priority })} &middot;
            {program.enabled ? m.common_enabled() : m.common_disabled()}
            {#if program.model_filter}
              &middot; <TagBadge color={filterChipColor.models}>{m.transform_models_chip({ filter: program.model_filter })}</TagBadge>
            {/if}
            {#if program.app_filter}
              &middot; <TagBadge color={filterChipColor.apps}>{m.transform_apps_chip({ filter: program.app_filter })}</TagBadge>
            {/if}
            {#if program.trigger_regex}
              &middot; <TagBadge color={filterChipColor.apps}>{m.transform_trigger_chip({ regex: program.trigger_regex })}</TagBadge>
            {/if}
            {#if program.match_mode === 'span'}
              &middot; <TagBadge color={scopeColor(program.scope)}>{m.transform_per_match()}</TagBadge>
            {/if}
          </p>
        </div>
      </div>
      <div class="flex items-center gap-2">
        <button
          onclick={() => (showTestPanel = !showTestPanel)}
          aria-expanded={showTestPanel}
          class="px-4 py-2 rounded-lg border border-(--border) text-(--text-secondary) hover:text-(--text-primary) hover:bg-(--bg-elevated) transition-colors text-sm"
        >
          {showTestPanel ? m.transform_test_hide() : m.transform_test_show()}
        </button>
        <button
          onclick={() => (confirmDelete = true)}
          class="px-4 py-2 rounded-lg border border-(--error)/30 text-(--error) hover:bg-(--error-bg) transition-colors text-sm"
        >
          {m.common_delete()}
        </button>
      </div>
    </div>

    {#if error}
      <Callout severity="error" title={error} />
    {/if}

    {#if success}
      <Callout severity="success" title={success} />
    {/if}

    <div class="grid grid-cols-1 {showTestPanel ? 'lg:grid-cols-2' : ''} gap-6">
      <!-- Editor column -->
      <div class="space-y-4">
        <!-- Metadata fields -->
        <div class="rounded-xl border border-(--border) bg-(--bg-secondary) p-5 space-y-4">
          <div class="grid grid-cols-2 gap-4">
            <div>
              <label for="prog-name" class="block text-sm font-medium text-(--text-secondary) mb-1">{m.common_name()}</label>
              <input
                id="prog-name"
                type="text"
                bind:value={name}
                class="w-full px-3 py-2 rounded-lg bg-(--bg-primary) border border-(--border) text-(--text-primary) text-sm focus:outline-hidden"
              />
            </div>
            <div class="grid grid-cols-2 gap-2">
              <div>
                <label for="prog-scope" class="block text-sm font-medium text-(--text-secondary) mb-1">{m.tool_rule_scope()}</label>
                <SelectInput
                  id="prog-scope"
                  bind:value={scope}
                >
                  <option value="global">{m.transform_scope_global()}</option>
                  {#if program.phase === 'response'}
                    <option value="text">{m.transform_scope_text()}</option>
                    <option value="tool">{m.common_tool()}</option>
                    <option value="thinking">{m.transform_scope_thinking()}</option>
                  {:else}
                    <option value="system_prompt">{m.transform_scope_system_prompt()}</option>
                    <option value="messages">{m.transform_scope_messages()}</option>
                    <option value="tools">{m.common_tools()}</option>
                  {/if}
                </SelectInput>
              </div>
              <div>
                <label for="prog-priority" class="block text-sm font-medium text-(--text-secondary) mb-1">{m.common_priority()}</label>
                <input
                  id="prog-priority"
                  type="number"
                  bind:value={priority}
                  class="w-full px-3 py-2 rounded-lg bg-(--bg-primary) border border-(--border) text-(--text-primary) text-sm focus:outline-hidden"
                />
              </div>
            </div>
          </div>

          <div>
            <label for="prog-match-mode" class="block text-sm font-medium text-(--text-secondary) mb-1">{m.transform_execution()}</label>
            <SelectInput id="prog-match-mode" bind:value={matchMode}>
              <option value="full">{m.transform_full()}</option>
              <option value="span">{m.transform_span()}</option>
            </SelectInput>
            <p class="mt-1 text-xs text-(--text-secondary)">
              {#if matchMode === 'span'}
                <RichText text={m.transform_span_long()} />
              {:else}
                <RichText text={m.transform_full_long()} />
              {/if}
            </p>
          </div>

          <div>
            <label for="prog-desc" class="block text-sm font-medium text-(--text-secondary) mb-1">{m.common_description()}</label>
            <textarea
              id="prog-desc"
              bind:value={description}
              rows="3"
              class="w-full px-3 py-2 rounded-lg bg-(--bg-primary) border border-(--border) text-(--text-primary) text-sm focus:outline-hidden resize-y"
              placeholder={m.transform_description_placeholder()}
            ></textarea>
          </div>

          <div class="flex gap-4">
            <div class="flex-1">
              <label for="prog-model-filter" class="block text-sm font-medium text-(--text-secondary) mb-1">{m.transform_model_filter()}</label>
              <input
                id="prog-model-filter"
                type="text"
                bind:value={modelFilter}
                class="w-full px-3 py-2 rounded-lg bg-(--bg-primary) border border-(--border) text-(--text-primary) text-sm focus:outline-hidden"
                placeholder={m.transform_eg_models()}
              />
            </div>
            <div class="flex-1">
              <label for="prog-app-filter" class="block text-sm font-medium text-(--text-secondary) mb-1">{m.transform_app_filter()}</label>
              <input
                id="prog-app-filter"
                type="text"
                bind:value={appFilter}
                class="w-full px-3 py-2 rounded-lg bg-(--bg-primary) border border-(--border) text-(--text-primary) text-sm focus:outline-hidden"
                placeholder={m.transform_eg_apps()}
              />
            </div>
          </div>

          <div>
            <label for="prog-trigger-regex" class="block text-sm font-medium text-(--text-secondary) mb-1">
              {matchMode === 'span' ? m.transform_match_pattern() : m.transform_trigger_regex()}
              {#if matchMode === 'span'}<span class="text-(--error)">*</span>{/if}
            </label>
            <input
              id="prog-trigger-regex"
              type="text"
              bind:value={triggerRegex}
              class="w-full px-3 py-2 rounded-lg bg-(--bg-primary) border border-(--border) text-(--text-primary) text-sm font-mono focus:outline-hidden"
              placeholder={matchMode === 'span'
                ? m.transform_pattern_required()
                : m.transform_trigger_eg()}
            />
            {#if spanNeedsTrigger}
              <p class="mt-1 text-xs text-(--error)">{m.transform_span_needs()}</p>
            {/if}
          </div>

          <ToggleSetting label={m.common_enabled()} bind:value={enabled} />
        </div>

        <!-- Source editor -->
        <div class="rounded-xl border border-(--border) bg-(--bg-secondary) overflow-hidden">
          <div class="flex items-center justify-between px-4 py-3 border-b border-(--border)">
            <span class="text-sm font-medium text-(--text-primary)">{m.transform_source()}</span>
            <div class="flex items-center gap-2">
              {#if validationStatus === 'checking'}
                <span class="text-xs text-(--text-secondary)">{m.transform_checking()}</span>
              {:else if validationStatus === 'valid'}
                <span class="flex items-center gap-1 text-xs text-(--success)">
                  <Icon name="check" size="sm" tone="success" />
                  {m.transform_valid()}
                </span>
              {:else if validationStatus === 'invalid'}
                <span class="flex items-center gap-1 text-xs text-(--error)" title={validationError}>
                  <Icon name="close" size="sm" tone="error" />
                  {m.transform_error()}
                </span>
              {/if}
            </div>
          </div>
          <textarea
            bind:value={source}
            oninput={onSourceChange}
            rows="20"
            class="w-full px-4 py-3 bg-(--bg-primary) text-(--text-primary) font-mono text-sm resize-y focus:outline-hidden border-0"
            spellcheck="false"
          ></textarea>
          {#if validationStatus === 'invalid' && validationError}
            <FormError message={validationError} class="m-3" />
          {/if}
        </div>

        <!-- Save button -->
        <div class="flex items-center gap-3">
          <button
            onclick={save}
            disabled={saving || spanNeedsTrigger}
            class="btn-primary px-6 py-2.5"
          >
            {saving ? m.common_saving() : m.transform_save()}
          </button>
          <span class="text-xs text-(--text-secondary)">
            {m.transform_save_note()}
          </span>
        </div>
      </div>

      <!-- Test panel column -->
      {#if showTestPanel}
        <div class="space-y-4">
          <div class="rounded-xl border border-(--border) bg-(--bg-secondary) overflow-hidden">
            <div class="flex items-center justify-between px-4 py-3 border-b border-(--border)">
              <span class="text-sm font-medium text-(--text-primary)">{m.transform_test_context()}</span>
              <button
                onclick={runTest}
                disabled={testing}
                class="btn-primary px-3 py-1.5 text-xs"
              >
                {testing ? m.transform_test_running() : m.transform_test_run()}
              </button>
            </div>
            <textarea
              bind:value={testContext}
              rows="14"
              class="w-full px-4 py-3 bg-(--bg-primary) text-(--text-primary) font-mono text-xs resize-y focus:outline-hidden border-0"
              spellcheck="false"
            ></textarea>
          </div>

          <FormError message={testError} />

          {#if testResult}
            <div class="rounded-xl border border-(--success)/30 bg-(--success-bg) overflow-hidden">
              <div class="px-4 py-3 border-b border-(--success)/30">
                <p class="text-sm font-medium text-(--success)">{m.transform_test_result()}</p>
              </div>
              <pre class="px-4 py-3 text-xs text-(--text-primary) font-mono whitespace-pre-wrap overflow-auto max-h-96">{JSON.stringify(testResult, null, 2)}</pre>
            </div>
          {/if}
        </div>
      {/if}
    </div>
  </div>
{/if}

<ConfirmDialog
  open={confirmDelete}
  title={m.transform_delete_title()}
  message={m.transform_delete_ask({ name: program?.name ?? name })}
  confirmLabel={m.common_delete()}
  destructive
  onconfirm={handleDelete}
  oncancel={() => (confirmDelete = false)}
/>
