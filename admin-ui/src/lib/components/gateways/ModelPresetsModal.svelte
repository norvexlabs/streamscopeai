<script lang="ts">
  // The presets of one model: how it may be invoked. Built anew for each model, so a
  // slow answer for another one finds its dialog gone.
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import type { ModelResponse, ServerResponse } from '#lib/api-types.js';
  import { ask } from '#lib/ask.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { LatestRead } from '#lib/latestRead.js';
  import { toast } from '#lib/toast.svelte.js';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import PresetEditor from '#lib/components/PresetEditor.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
  import { onMount } from 'svelte';

  type Preset = components['schemas']['PresetResponse'];

  interface Props {
    model: ModelResponse;
    server: ServerResponse;
    onclose: () => void;
  }
  let { model, server, onclose }: Props = $props();

  /** `null` until they are read. */
  let presets = $state<Preset[] | null>(null);
  let failure = $state('');
  /** What the editor is open on; `preset: null` = a new one. */
  let editor = $state.raw<{ preset: Preset | null } | null>(null);
  const guard = useDirtyForm();
  const reads = new LatestRead();

  onMount(() => void load());

  async function load() {
    const landed = reads.begin(null);
    const { data, error } = await adminApi.GET('/api/v1/admin/upstream-models/{model_id}/presets', { params: { path: { model_id: model.id } } });
    if (!landed()) return;
    if (error || !data) {
      failure = extractError(error);
      return;
    }
    failure = '';
    presets = data.items;
  }

  /** Opens the editor on something else, or closes it: what is typed is asked about. */
  async function edit(next: { preset: Preset | null } | null) {
    if (!(await guard.confirmDiscard())) return;
    guard.markClean();
    editor = next;
  }

  async function saved() {
    guard.markClean();
    editor = null;
    toast.success(m.llm_preset_saved());
    await load();
  }

  async function setDefault(preset: Preset) {
    const { error } = await adminApi.POST('/api/v1/admin/upstream-models/{model_id}/presets/{preset_id}/actions/set-default', {
      params: { path: { model_id: model.id, preset_id: preset.id } },
    });
    if (error) {
      toast.error(m.llm_preset_default_failed(), { body: extractError(error) });
      return;
    }
    toast.success(m.llm_preset_default_set({ name: preset.name }));
    await load();
  }

  async function remove(preset: Preset) {
    const yes = await ask({
      title: m.llm_preset_delete_title(),
      message: m.llm_preset_delete_body({ name: preset.name }),
      confirmLabel: m.common_delete(),
      destructive: true,
    });
    if (!yes) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/upstream-models/{model_id}/presets/{preset_id}', {
      params: { path: { model_id: model.id, preset_id: preset.id } },
    });
    if (error) {
      toast.error(m.llm_preset_delete_failed(), { body: extractError(error) });
      return;
    }
    toast.success(m.llm_preset_deleted());
    // The one deleted may be the one under edit.
    if (editor?.preset?.id === preset.id) {
      guard.markClean();
      editor = null;
    }
    await load();
  }

  function posture(preset: Preset): string {
    switch (preset.client_posture) {
      case 'enforced':
        return m.llm_preset_posture_enforced();
      case 'listed':
        return m.llm_posture_listed({ params: preset.client_params.join(', ') });
      case 'all':
        return m.llm_posture_all();
    }
  }

  /** What the preset states, on one line: `temperature=0.2 · effort=high`. */
  function summary(settings: Record<string, unknown>): string {
    const parts: string[] = [];
    const walk = (group: Record<string, unknown>) => {
      for (const [key, value] of Object.entries(group)) {
        if (Array.isArray(value)) parts.push(`${key}=[${value.length}]`);
        else if (value && typeof value === 'object') walk(value as Record<string, unknown>);
        else parts.push(`${key}=${String(value)}`);
      }
    };
    walk(settings);
    return parts.length ? parts.join(' · ') : m.llm_preset_empty();
  }
</script>

{#snippet add()}<button type="button" onclick={() => void edit({ preset: null })} class="btn-primary">{m.llm_add_preset_plus()}</button>{/snippet}

<Modal open title={m.llm_presets_of({ model: model.upstream_model })} {onclose} onCloseRequest={guard.confirmDiscard} maxWidth="max-w-6xl">
  <div class="space-y-4 py-2">
    <p class="text-xs text-(--text-secondary)">{m.llm_presets_intro()}</p>

    {#if editor}
      <div oninput={guard.markDirty} onchange={guard.markDirty}>
        {#key editor}
          <PresetEditor modelId={model.id} preset={editor.preset} vllm={server.provider === 'vllm'} onsaved={() => void saved()} oncancel={() => void edit(null)} onedited={guard.markDirty} />
        {/key}
      </div>
    {:else if presets?.length}
      <div class="flex justify-end">{@render add()}</div>
    {/if}

    <ListCard
      loading={!presets}
      error={failure}
      errorTitle={m.llm_presets_load_failed()}
      onretry={() => void load()}
      empty={presets?.length === 0}
      emptyTitle={m.llm_no_presets()}
      emptyAction={editor ? undefined : add}
      label={m.llm_presets()}
    >
      {#each presets ?? [] as preset (preset.id)}
        <ListRow testid="preset" name={preset.name} onopen={() => void edit({ preset })}>
          {#snippet badges()}{#if preset.is_default}<TagBadge color="teal">{m.common_default()}</TagBadge>{/if}{/snippet}
          {#snippet about()}
            <p class="mt-0.5 truncate font-mono text-xs text-(--text-secondary)" title={summary(preset.settings)}>{summary(preset.settings)}</p>
            <p class="text-xs text-(--text-tertiary)">{posture(preset)}</p>
          {/snippet}
          {#snippet actions()}
            <RowMenu
              name={preset.name}
              actions={[
                { label: m.common_edit(), run: () => void edit({ preset }) },
                !preset.is_default && { label: m.llm_set_default(), run: () => void setDefault(preset) },
                !preset.is_default && { label: m.common_delete(), run: () => void remove(preset), danger: true },
              ]}
            />
          {/snippet}
        </ListRow>
      {/each}
    </ListCard>
  </div>
</Modal>

<ConfirmDialog
  open={guard.confirmOpen}
  title={m.form_discard_title()}
  message={m.form_discard_body()}
  confirmLabel={m.form_discard()}
  cancelLabel={m.form_keep_editing()}
  destructive
  onconfirm={guard.acceptDiscard}
  oncancel={guard.rejectDiscard}
/>
