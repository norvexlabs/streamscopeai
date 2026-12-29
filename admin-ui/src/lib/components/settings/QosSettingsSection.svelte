<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import Callout from '#lib/components/Callout.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { formatDuration } from '#lib/formatters.js';
  import { assignmentSummary, effectiveWait, formatWaitRange } from '#lib/qos.js';
  import { onMount } from 'svelte';

  type QosClass = components['schemas']['QosClass'];
  type DeploymentLimits = components['schemas']['QosDeploymentLimits'];
  type MintKind = 'interactive' | 'automation';

  let classes = $state<QosClass[]>([]);
  let limits = $state<DeploymentLimits | null>(null);
  let loading = $state(true);

  // ── Editor ──
  const form = useDirtyForm();
  let showForm = $state(false);
  let editing = $state<QosClass | null>(null);
  let formName = $state('');
  let formDescription = $state('');
  let formRank = $state<number | undefined>(10);
  let formSheddable = $state(false);
  let formTtlSeconds = $state<number | undefined>(undefined);
  let formDefault = $state(false);
  let formMintInteractive = $state(false);
  let formMintAutomation = $state(false);
  let formError = $state('');
  let saving = $state(false);

  // ── Delete + reassign ──
  let deleteTarget = $state<QosClass | null>(null);
  let reassignTo = $state('');
  let deleting = $state(false);

  function referenceCount(c: QosClass): number {
    return c.workspace_count + c.key_count + c.route_target_count;
  }

  /** The sentence under the list, generated from the live order so it stays
   *  true after an admin re-ranks or renames a class. */
  const ladder = $derived(
    classes.length === 0
      ? ''
      : classes.map((c) => c.name).join(' → ')
  );

  /** Both hold limits, or nothing: a gateway whose values could not be read
   *  states none, and a guessed wait would read as a promise. */
  const holds = $derived(
    limits?.default_hold && limits?.max_wait ? { default_hold: limits.default_hold, max_wait: limits.max_wait } : null,
  );
  const defaultWaitText = $derived(holds ? formatWaitRange(holds.default_hold, formatDuration) : null);
  const maxWaitText = $derived(holds ? formatWaitRange(holds.max_wait, formatDuration) : null);
  /** The wait being typed, as the gateway would apply it. */
  const formWait = $derived(
    effectiveWait(formTtlSeconds == null ? null : Math.round(formTtlSeconds * 1000), holds),
  );

  /** Which class holds a star now, for the editor's "currently" hint. */
  const holderOf = (pick: (c: QosClass) => boolean) => classes.find(pick)?.name ?? null;
  const withHolder = (help: string, holder: string | null) => (holder ? `${help} ${m.settings_qos_currently({ name: holder })}` : help);

  async function load() {
    loading = true;
    const [c, l] = await Promise.all([
      adminApi.GET('/api/v1/admin/qos-classes', {}),
      adminApi.GET('/api/v1/admin/qos-classes/deployment-limits', {}),
    ]);
    if (c.error) {
      toast.error(m.settings_qos_load_failed(), { body: extractError(c.error) });
    } else {
      classes = c.data?.items ?? [];
    }
    // Without the limits the page still works; waits read "deployment
    // default" instead of a number rather than guessing one.
    limits = l.error ? null : (l.data ?? null);
    loading = false;
  }

  function closeForm() {
    form.markClean();
    showForm = false;
  }

  function openForm(c: QosClass | null) {
    editing = c;
    formName = c?.name ?? '';
    formDescription = c?.description ?? '';
    formRank = c ? c.rank : (classes.at(-1)?.rank ?? 0) + 10;
    formSheddable = c?.sheddable ?? false;
    formTtlSeconds = c?.queue_ttl_ms == null ? undefined : Math.round(c.queue_ttl_ms / 1000);
    formDefault = c?.is_default ?? false;
    formMintInteractive = c?.mint_default_for === 'interactive';
    formMintAutomation = c?.mint_default_for === 'automation';
    formError = '';
    form.markClean();
    showForm = true;
  }

  /** Moves or clears the stars the editor changed. Each is its own action on
   *  the server; the first to fail stops the rest and says which. */
  async function applyStars(id: string, before: QosClass | null): Promise<string | null> {
    if (formDefault && !before?.is_default) {
      const { error } = await adminApi.POST('/api/v1/admin/qos-classes/{id}/actions/set-default', {
        params: { path: { id } },
      });
      if (error) return m.settings_qos_star_failed({ reason: extractError(error) });
    }
    const wasMint = before?.mint_default_for ?? null;
    const wantMint: MintKind | null = formMintInteractive ? 'interactive' : formMintAutomation ? 'automation' : null;
    if (wantMint !== wasMint) {
      const { error } = await adminApi.POST('/api/v1/admin/qos-classes/{id}/actions/set-mint-default', {
        params: { path: { id } },
        body: { kind: wantMint },
      });
      if (error) return m.settings_qos_mint_failed({ reason: extractError(error) });
    }
    return null;
  }

  async function save() {
    if (!formName.trim()) {
      formError = m.settings_name_required();
      return;
    }
    if (formRank == null) {
      formError = m.settings_qos_rank_required();
      return;
    }
    saving = true;
    formError = '';
    const queue_ttl_ms = formTtlSeconds == null ? null : Math.round(formTtlSeconds * 1000);
    const body = {
      name: formName.trim(),
      description: formDescription,
      rank: formRank,
      sheddable: formSheddable,
      queue_ttl_ms,
    };
    let id = editing?.id ?? null;
    if (editing) {
      const { error } = await adminApi.PATCH('/api/v1/admin/qos-classes/{id}', {
        params: { path: { id: editing.id } },
        body,
      });
      if (error) {
        saving = false;
        formError = extractError(error);
        return;
      }
    } else {
      const { data, error } = await adminApi.POST('/api/v1/admin/qos-classes', { body });
      if (error || !data) {
        saving = false;
        formError = error ? extractError(error) : m.settings_qos_not_created();
        return;
      }
      id = data.id;
    }
    const starError = id ? await applyStars(id, editing) : null;
    saving = false;
    await load();
    if (starError) {
      // The class itself is saved; keep the editor open on what did not land.
      editing = classes.find((c) => c.id === id) ?? editing;
      formError = starError;
      return;
    }
    closeForm();
    toast.success(editing ? m.settings_qos_updated() : m.settings_qos_created());
  }

  async function confirmDelete() {
    if (!deleteTarget) return;
    deleting = true;
    const needsMove = referenceCount(deleteTarget) > 0;
    const { error: err } = await adminApi.DELETE('/api/v1/admin/qos-classes/{id}', {
      params: {
        path: { id: deleteTarget.id },
        query: needsMove ? { reassign_to: reassignTo } : {},
      },
    });
    deleting = false;
    if (err) {
      const code = extractErrorCode(err);
      toast.error(
        code === 'qos_class_in_use'
          ? m.settings_qos_in_use()
          : m.settings_qos_delete_failed(),
        { body: extractError(err) },
      );
      return;
    }
    deleteTarget = null;
    toast.success(m.settings_qos_deleted());
    await load();
  }

  function openDelete(c: QosClass) {
    deleteTarget = c;
    reassignTo = classes.find((o) => o.id !== c.id && o.is_default)?.id ?? '';
  }

  onMount(load);
</script>

<div class="space-y-6">
  <div>
    <h3 class="text-sm font-semibold text-(--text-primary)">{m.settings_qos_title()}</h3>
    <p class="text-xs text-(--text-secondary) mt-1 max-w-3xl">
      {m.settings_qos_intro()}
    </p>
    {#if ladder}
      <p class="text-xs text-(--text-secondary) mt-2">
        {m.settings_qos_order()} <span class="font-medium text-(--text-primary)">{ladder}</span>.
        {m.settings_qos_order_within()}
      </p>
    {/if}
    {#if defaultWaitText && maxWaitText}
      <p class="text-xs text-(--text-secondary) mt-2" data-testid="qos-deployment-limits">
        <RichText text={m.settings_qos_limits({ wait: defaultWaitText, max: maxWaitText })} strongClass="font-medium text-(--text-primary)" />
      </p>
    {/if}
  </div>

  <div class="flex items-center justify-between">
    <div>
      <h4 class="text-sm font-semibold text-(--text-primary)">{m.settings_qos_classes()}</h4>
      <p class="text-xs text-(--text-secondary) mt-0.5">
        {m.settings_qos_classes_help()}
      </p>
    </div>
    <button
      onclick={() => openForm(null)}
      class="px-3 py-1.5 bg-(--accent) hover:bg-(--accent-hover) text-(--accent-fg) text-sm font-medium rounded-lg transition-colors"
    >
      {m.settings_qos_new()}
    </button>
  </div>

  {#if loading}
    <div class="w-32 h-4 bg-(--bg-primary) rounded-sm animate-pulse"></div>
  {:else if classes.length === 0}
    <p class="text-xs text-(--text-secondary) px-3 py-4 text-center">
      {m.settings_qos_none()}
    </p>
  {:else}
    <div class="overflow-x-auto">
      <table class="w-full text-sm">
        <thead>
          <tr class="border-b border-(--border)">
            <th class="px-3 py-2 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.settings_qos_class()}</th>
            <th class="px-3 py-2 text-right text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.settings_qos_rank()}</th>
            <th class="px-3 py-2 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.settings_qos_saturation()}</th>
            <th class="px-3 py-2 text-right text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.settings_qos_waits()}</th>
            <th class="px-3 py-2 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium" title={m.settings_qos_assigned_tip()}>{m.settings_qos_assigned()}</th>
            <th class="px-3 py-2"></th>
          </tr>
        </thead>
        <tbody>
          {#each classes as c (c.id)}
            {const wait = $derived(effectiveWait(c.queue_ttl_ms, holds))}
            {const assigned = $derived(assignmentSummary(c))}
            <tr class="border-b border-(--border) hover:bg-(--bg-elevated) transition-colors" data-qos-class={c.name}>
              <td class="px-3 py-2">
                <div class="flex items-center gap-2 flex-wrap">
                  <span class="font-medium text-(--text-primary)">{c.name}</span>
                  {#if c.is_default}
                    <TagBadge color="teal" title={m.settings_qos_default_tip()}>{m.settings_qos_star_default()}</TagBadge>
                  {/if}
                  {#if c.mint_default_for === 'interactive'}
                    <TagBadge color="blue" title={m.settings_qos_tool_tip()}>{m.settings_qos_star_tool()}</TagBadge>
                  {/if}
                  {#if c.mint_default_for === 'automation'}
                    <TagBadge color="neutral" title={m.settings_qos_auto_tip()}>{m.settings_qos_star_auto()}</TagBadge>
                  {/if}
                </div>
                {#if c.description}
                  <p class="text-xs text-(--text-secondary) mt-0.5">{c.description}</p>
                {/if}
              </td>
              <td class="px-3 py-2 text-right font-mono text-(--text-secondary)">{c.rank}</td>
              <td class="px-3 py-2 text-(--text-secondary)">
                {c.sheddable ? m.settings_qos_refused_now() : m.settings_qos_waits_turn()}
              </td>
              <td class="px-3 py-2 text-right font-mono whitespace-nowrap" data-qos-wait>
                {#if c.sheddable}
                  <span class="text-(--text-tertiary)" title={m.settings_qos_never_waits()}>--</span>
                {:else if wait == null}
                  <span class="text-(--text-tertiary)">{c.queue_ttl_ms == null ? m.settings_qos_deployment_default() : formatDuration(c.queue_ttl_ms)}</span>
                {:else if wait.source === 'default'}
                  <span class="text-(--text-tertiary)" title={m.settings_qos_default_wait_tip()}>{m.settings_qos_wait_default({ wait: formatWaitRange(wait, formatDuration) })}</span>
                {:else if wait.capped}
                  <span class="text-(--warning-text)" title={m.settings_qos_capped_tip({ asked: formatDuration(c.queue_ttl_ms), max: maxWaitText ?? '--' })}>{m.settings_qos_wait_capped({ wait: formatWaitRange(wait, formatDuration) })}</span>
                {:else}
                  <span class="text-(--text-secondary)">{formatWaitRange(wait, formatDuration)}</span>
                {/if}
              </td>
              <td class="px-3 py-2 text-xs text-(--text-secondary)" data-qos-assigned>
                {assigned.length > 0 ? assigned.join(' · ') : m.settings_qos_nothing()}
              </td>
              <td class="px-3 py-2 text-right whitespace-nowrap">
                <button onclick={() => openForm(c)} class="text-xs text-(--accent) hover:underline">{m.common_edit()}</button>
                {#if !c.is_default}
                  <button onclick={() => openDelete(c)} class="ml-3 text-xs text-(--error) hover:underline">{m.common_delete()}</button>
                {/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</div>

<FormModal
  open={showForm}
  title={editing ? m.settings_qos_edit_title() : m.settings_qos_new_title()}
  {form}
  {saving}
  error={formError}
  saveLabel={m.common_save()}
  onclose={closeForm}
  onsave={save}
  maxWidth="max-w-lg"
>
  <FormField label={m.common_name()} for="qos-name">
    <TextInput id="qos-name" bind:value={formName} oninput={form.markDirty} placeholder={m.settings_qos_name_example()} />
  </FormField>
  <FormField label={m.common_description()} for="qos-description">
    <TextInput id="qos-description" bind:value={formDescription} oninput={form.markDirty} placeholder={m.settings_qos_description_example()} />
  </FormField>
  <FormField label={m.settings_qos_rank()} for="qos-rank" help={m.settings_qos_rank_help()}>
    <NumberInput id="qos-rank" bind:value={formRank} oninput={form.markDirty} />
  </FormField>
  <FormField label={m.settings_qos_saturation()} for="qos-shed">
    <SelectInput
      id="qos-shed"
      bind:value={() => (formSheddable ? 'shed' : 'queue'), (v) => (formSheddable = v === 'shed')}
      onchange={form.markDirty}
    >
      <option value="queue">{m.settings_qos_opt_wait()}</option>
      <option value="shed">{m.settings_qos_opt_refuse()}</option>
    </SelectInput>
  </FormField>
  {#if formSheddable}
    <Callout severity="warning" title={m.settings_qos_shed_title()}>
      {m.settings_qos_shed_body()}
    </Callout>
  {:else}
    <FormField
      label={m.settings_qos_wait_label()}
      for="qos-wait"
      help={maxWaitText
        ? m.settings_qos_wait_help_max({ max: maxWaitText })
        : m.settings_qos_wait_help()}
    >
      <NumberInput
        id="qos-wait"
        bind:value={formTtlSeconds}
        oninput={form.markDirty}
        min={1}
        max={600}
        placeholder={defaultWaitText ? m.settings_qos_wait_placeholder({ wait: defaultWaitText }) : m.settings_qos_deployment_default()}
      />
    </FormField>
    {#if formWait?.capped}
      <Callout severity="info" title={m.settings_qos_capped_title()}>
        {m.settings_qos_capped_body({ max: maxWaitText ?? '--', wait: formatWaitRange(formWait, formatDuration) })}
      </Callout>
    {/if}
  {/if}

  <div class="pt-2 border-t border-(--border) space-y-3">
    <p class="text-xs text-(--text-secondary) uppercase tracking-wider">{m.settings_qos_default_for()}</p>
    <ToggleSetting
      label={m.settings_qos_any()}
      description={editing?.is_default
        ? m.settings_qos_any_locked()
        : withHolder(m.settings_qos_any_help(), holderOf((c) => c.is_default))}
      bind:value={formDefault}
      onValueChange={form.markDirty}
      disabled={editing?.is_default ?? false}
    />
    <ToggleSetting
      label={m.settings_qos_tool_keys()}
      description={withHolder(m.settings_qos_tool_keys_help(), formMintInteractive ? null : holderOf((c) => c.mint_default_for === 'interactive'))}
      bind:value={formMintInteractive}
      onValueChange={(v) => { form.markDirty(); if (v) formMintAutomation = false; }}
    />
    <ToggleSetting
      label={m.settings_qos_auto_keys()}
      description={withHolder(m.settings_qos_auto_keys_help(), formMintAutomation ? null : holderOf((c) => c.mint_default_for === 'automation'))}
      bind:value={formMintAutomation}
      onValueChange={(v) => { form.markDirty(); if (v) formMintInteractive = false; }}
    />
  </div>
</FormModal>

<Modal open={deleteTarget !== null} title={m.settings_qos_delete_title()} onclose={() => (deleteTarget = null)} maxWidth="max-w-md">
  {#if deleteTarget}
    <p class="text-sm text-(--text-primary)">
      {m.settings_delete_named({ name: deleteTarget.name })}
    </p>
    {#if referenceCount(deleteTarget) > 0}
      <p class="text-sm text-(--text-secondary) mt-2">
        {m.settings_qos_delete_used({ uses: assignmentSummary({ ...deleteTarget, is_default: false }).join(', ') })}
      </p>
      <div class="mt-3">
        <FormField label={m.settings_qos_move()} for="qos-reassign">
          <SelectInput id="qos-reassign" bind:value={reassignTo}>
            {#each classes.filter((c) => c.id !== deleteTarget?.id) as c (c.id)}
              <option value={c.id}>{c.name}</option>
            {/each}
          </SelectInput>
        </FormField>
      </div>
    {:else}
      <p class="text-sm text-(--text-secondary) mt-2">{m.settings_qos_delete_unused()}</p>
    {/if}
    <div class="flex items-center gap-3 mt-4">
      <button
        onclick={confirmDelete}
        disabled={deleting || (referenceCount(deleteTarget) > 0 && !reassignTo)}
        class="px-3 py-1.5 bg-(--error) hover:bg-(--error)/85 text-(--error-fg) text-sm font-medium rounded-lg transition-colors disabled:opacity-50"
      >
        {deleting ? m.common_deleting() : m.common_delete()}
      </button>
      <button
        onclick={() => (deleteTarget = null)}
        class="px-3 py-1.5 bg-(--bg-primary) border border-(--border) text-(--text-primary) text-sm font-medium rounded-lg transition-colors"
      >
        {m.common_cancel()}
      </button>
    </div>
  {/if}
</Modal>
