<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import Callout from '#lib/components/Callout.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import SaveBar from '#lib/components/forms/SaveBar.svelte';
  import StoredForm from '#lib/components/forms/StoredForm.svelte';
  import TextArea from '#lib/components/forms/TextArea.svelte';
  import { useDraft } from '#lib/draft.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import { onMount } from 'svelte';

  type Egress = components['schemas']['EgressSettings'];
  type Surface = Extract<keyof Egress, string>;

  const SURFACES: { id: Surface; label: string; hint: string }[] = [
    { id: 'llm', label: m.settings_egress_llm(), hint: m.settings_egress_llm_hint() },
    { id: 'mcp', label: m.settings_egress_mcp(), hint: m.settings_egress_mcp_hint() },
    { id: 'a2a', label: m.settings_egress_a2a(), hint: m.settings_egress_a2a_hint() },
    { id: 'oidc', label: m.settings_egress_oidc(), hint: m.settings_egress_oidc_hint() },
    { id: 'extensions', label: m.settings_egress_extensions(), hint: m.settings_egress_extensions_hint() },
    { id: 'export', label: m.settings_egress_export(), hint: m.settings_egress_export_hint() },
    { id: 'notifications', label: m.settings_egress_notifications(), hint: m.settings_egress_notifications_hint() },
    { id: 'upstream_token', label: m.settings_egress_token(), hint: m.settings_egress_token_hint() },
    { id: 'secret_store', label: m.settings_egress_secret_store(), hint: m.settings_egress_secret_store_hint() },
    { id: 'web', label: m.settings_egress_web(), hint: m.settings_egress_web_hint() },
    { id: 'cimd', label: m.settings_egress_cimd(), hint: m.settings_egress_cimd_hint() },
  ];

  let loading = $state(true);
  let loadError = $state('');
  let saving = $state(false);
  const draft = useDraft(Object.fromEntries(SURFACES.map((s) => [s.id, ''])) as Record<Surface, string>);

  function toText(e: Egress): Record<Surface, string> {
    const out = {} as Record<Surface, string>;
    for (const s of SURFACES) out[s.id] = e[s.id].join('\n');
    return out;
  }

  function toList(text: string): string[] {
    return text
      .split(/[\n,]/)
      .map((v) => v.trim())
      .filter((v) => v !== '');
  }

  async function load() {
    loading = true;
    const { data, error } = await adminApi.GET('/api/v1/admin/global/egress');
    loadError = error ? extractError(error) : '';
    if (data) draft.seed(toText(data));
    loading = false;
  }

  onMount(load);

  async function save() {
    saving = true;
    const sent = draft.snapshot();
    const body: components['schemas']['UpdateEgressSettings'] = {};
    for (const id of Object.keys(draft.changes()) as Surface[]) body[id] = toList(sent[id]);
    const { data, error } = await adminApi.PATCH('/api/v1/admin/global/egress', { body });
    if (error) {
      toast.error(m.settings_egress_save_failed(), { body: extractError(error), code: extractErrorCode(error) ?? undefined });
    } else if (data) {
      draft.savedChanges(sent, toText(data));
      toast.success(m.settings_egress_saved());
    }
    saving = false;
  }
</script>

<div class="space-y-6">
  <Callout severity="info" title={m.settings_egress_title()}>
    <RichText text={m.settings_egress_intro()} />
  </Callout>

  <StoredForm {loading} error={loadError} onretry={load}>
    <div class="grid gap-4 md:grid-cols-2">
      {#each SURFACES as s (s.id)}
        <div class="card p-4">
          <label for={`egress-${s.id}`} class="block text-sm font-semibold text-(--text-primary)">{s.label}</label>
          <p class="text-xs text-(--text-secondary) mt-0.5 mb-2">{s.hint}</p>
          <TextArea
            id={`egress-${s.id}`}
            data-surface={s.id}
            bind:value={draft.value[s.id]}
            mono
            rows={4}
            spellcheck="false"
            placeholder={m.settings_egress_none()}
          />
        </div>
      {/each}
    </div>

    {#if draft.dirty}
      <SaveBar {saving} data-testid="settings-save-bar" ondiscard={() => draft.discard()} onsave={save} />
    {/if}
  </StoredForm>
</div>
