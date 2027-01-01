<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import Callout from '#lib/components/Callout.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { formatDuration } from '#lib/formatters.js';
  import { assignmentSummary, effectiveWait, formatWaitRange } from '#lib/qos.js';
  import { onMount } from 'svelte';

  type QosClass = components['schemas']['QosClass'];
  type DeploymentLimits = components['schemas']['QosDeploymentLimits'];

  let classes = $state<QosClass[]>([]);
  let limits = $state<DeploymentLimits | null>(null);
  let loading = $state(true);
  let loadFailure = $state('');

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
    loadFailure = c.error ? extractError(c.error) : '';
    if (c.data) classes = c.data.items;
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

  async function save() {
    if (!formName.trim()) {
      formError = m.form_name_required();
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
      mint_default_for: formMintInteractive ? 'interactive' as const : formMintAutomation ? 'automation' as const : null,
      is_default: formDefault,
    };
    const { error } = editing
      ? await adminApi.PATCH('/api/v1/admin/qos-classes/{id}', { params: { path: { id: editing.id } }, body })
      : await adminApi.POST('/api/v1/admin/qos-classes', { body });
    saving = false;
    if (error) {
      formError = extractError(error);
      return;
    }
    void load();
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
    <h3 class="text-lg font-semibold text-(--text-primary)">{m.settings_qos_title()}</h3>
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

  <div class="flex items-center justify-between gap-4">
    <div>
      <h4 class="text-sm font-semibold text-(--text-primary)">{m.settings_qos_classes()}</h4>
      <p class="text-xs text-(--text-secondary) mt-0.5">
        {m.settings_qos_classes_help()}
      </p>
    </div>
    <button type="button" onclick={() => openForm(null)} disabled={!!loadFailure && classes.length === 0} class="btn-primary shrink-0">{m.settings_qos_new()}</button>
  </div>

  {#if loadFailure}
    <ReadFailure title={m.settings_qos_load_failed()} error={loadFailure} onretry={() => void load()} />
  {/if}
  {#if loading && classes.length === 0}
    <Skeleton variant="row" count={4} />
  {:else if classes.length === 0}
    {#if !loadFailure}
      <div class="card"><EmptyState title={m.settings_qos_none()} /></div>
    {/if}
  {:else}
    <div class="card overflow-x-auto">
      <table class="w-full text-sm">
        <thead>
          <tr class="border-b border-(--border)">
            <th class="px-3 py-2 text-left text-xs text-(--text-secondary) font-medium">{m.settings_qos_class()}</th>
            <th class="px-3 py-2 text-right text-xs text-(--text-secondary) font-medium">{m.settings_qos_rank()}</th>
            <th class="px-3 py-2 text-left text-xs text-(--text-secondary) font-medium">{m.settings_qos_saturation()}</th>
            <th class="px-3 py-2 text-right text-xs text-(--text-secondary) font-medium">{m.settings_qos_waits()}</th>
            <th class="px-3 py-2 text-left text-xs text-(--text-secondary) font-medium" title={m.settings_qos_assigned_tip()}>{m.settings_qos_assigned()}</th>
            <th class="px-3 py-2"></th>
          </tr>
        </thead>
        <tbody>
          {#each classes as c (c.id)}
            {const wait = $derived(effectiveWait(c.queue_ttl_ms, holds))}
            {const assigned = $derived(assignmentSummary(c))}
            <tr class="border-b border-(--border) last:border-0 hover:bg-(--bg-elevated) transition-colors" data-qos-class={c.name}>
              <td class="px-3 py-2">
                <div class="flex items-center gap-2 flex-wrap">
                  <button type="button" onclick={() => openForm(c)} class="text-left font-medium text-(--text-primary) hover:text-(--accent) hover:underline">{c.name}</button>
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
                <RowMenu name={c.name} actions={[
                  { label: m.common_edit(), run: () => openForm(c) },
                  !c.is_default && { label: m.common_delete(), run: () => openDelete(c), danger: true },
                ]} />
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
  saveLabel={editing ? m.common_save() : m.common_create()}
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
    <p class="text-sm font-medium text-(--text-primary)">{m.settings_qos_default_for()}</p>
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
  {/if}
  {#snippet footer()}
    <div class="flex justify-end gap-2">
      <button type="button" onclick={() => (deleteTarget = null)} class="btn-secondary">{m.common_cancel()}</button>
      <button
        type="button"
        onclick={confirmDelete}
        disabled={deleting || !deleteTarget || (referenceCount(deleteTarget) > 0 && !reassignTo)}
        class="rounded-lg bg-(--error) px-4 py-2 text-sm font-medium text-(--error-fg) transition-colors hover:bg-(--error)/85 disabled:opacity-50"
      >{deleting ? m.common_deleting() : m.common_delete()}</button>
    </div>
  {/snippet}
</Modal>
