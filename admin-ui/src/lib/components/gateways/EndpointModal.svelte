<script lang="ts">
  // Adds an endpoint to a server, or edits one. A URL the check objects to can still be
  // saved on purpose; a new host asks for the server's key again.
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode, isOverridableUpstreamError } from '#lib/api-helpers.js';
  import type { components } from '#lib/generated/api-types.js';
  import { toast } from '#lib/toast.svelte.js';
  import Callout from '#lib/components/Callout.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import SecretReferenceNote from '#lib/components/secrets/SecretReferenceNote.svelte';
  import { useModalDraft } from './modalDraft.svelte.js';

  type Endpoint = components['schemas']['EndpointResponse'];

  export interface EndpointTarget {
    /** `null` adds one. */
    endpoint: Endpoint | null;
    /** The limit the probe suggests for this engine, to look at before it is saved. */
    suggested?: number;
  }

  interface Props {
    server: components['schemas']['ServerDetailResponse'];
    /** `null` = closed. */
    target: EndpointTarget | null;
    onclose: () => void;
    onsaved: () => void;
  }
  let { server, target, onclose, onsaved }: Props = $props();

  let error = $state('');
  let saving = $state(false);
  let force = $state(false);
  let needsKey = $state(false);
  let preview = $state<components['schemas']['EndpointDiscoveryPreview'] | null>(null);
  let previewing = $state(false);

  const { draft, guard } = useModalDraft(
    () => target,
    (t: EndpointTarget | null) => ({
      url: t?.endpoint?.url ?? '',
      weight: (t?.endpoint?.weight ?? 1) as number | undefined,
      max_in_flight: t?.endpoint?.max_in_flight ?? undefined,
      waiting_threshold: t?.endpoint?.waiting_threshold ?? undefined,
      api_key: '',
    }),
    (t) => {
      error = '';
      force = false;
      needsKey = false;
      preview = null;
      // Not part of what is stored: it counts as a change.
      if (t.suggested !== undefined) draft.value.max_in_flight = t.suggested;
    },
  );
  const form = $derived(draft.value);
  const editing = $derived(target?.endpoint ?? null);
  const uid = $derived(editing ? 'edit-endpoint' : 'endpoint');

  function refuse(refused: unknown, fallback: string) {
    error = extractError(refused, fallback);
    const code = extractErrorCode(refused);
    if (code === 'stored_secret_reentry_required') needsKey = true;
    if (isOverridableUpstreamError(code)) force = true;
  }

  async function discover() {
    const url = form.url.trim();
    previewing = true;
    preview = null;
    const { data, error: refused } = await adminApi.POST('/api/v1/admin/servers/{id}/endpoints/actions/discover', {
      params: { path: { id: server.id } },
      body: { url, api_key: form.api_key || undefined },
    });
    previewing = false;
    // The answer is about the address asked for, not about one typed since.
    if (url !== form.url.trim()) return;
    if (refused || !data) {
      error = extractError(refused, m.llm_endpoint_discovery_failed());
      if (extractErrorCode(refused) === 'stored_secret_reentry_required') needsKey = true;
      return;
    }
    error = '';
    preview = data;
  }

  async function save() {
    const sent = draft.snapshot();
    const url = sent.url.trim();
    saving = true;
    if (!editing) {
      const { error: refused } = await adminApi.POST('/api/v1/admin/servers/{id}/endpoints', {
        params: { path: { id: server.id } },
        body: { url, weight: sent.weight ?? 1, api_key: sent.api_key || undefined, force },
      });
      saving = false;
      if (refused) return refuse(refused, m.llm_server_add_failed());
      toast.success(m.llm_server_endpoint_added());
      return onsaved();
    }
    const moved = url !== editing.url;
    const { error: refused } = await adminApi.PATCH('/api/v1/admin/servers/{id}/endpoints/{endpoint_id}', {
      params: { path: { id: server.id, endpoint_id: editing.id } },
      // Only what changed: a form open since before another save does not store an old limit.
      body: {
        url: moved ? url : undefined,
        api_key: (moved && sent.api_key) || undefined,
        weight: draft.changed('weight') ? sent.weight : undefined,
        max_in_flight: draft.changed('max_in_flight') ? (sent.max_in_flight ?? null) : undefined,
        waiting_threshold: draft.changed('waiting_threshold') ? (sent.waiting_threshold ?? null) : undefined,
        force,
      },
    });
    saving = false;
    if (refused) return refuse(refused, m.llm_server_endpoint_save_failed());
    toast.success(m.llm_server_endpoint_saved());
    onsaved();
  }

  const serverValue = (value: number | null | undefined) =>
    value != null ? m.llm_server_server_value({ value }) : m.llm_server_server_value_empty();
</script>

<FormModal
  open={target !== null}
  title={editing ? m.llm_server_edit_endpoint() : m.llm_server_add_endpoint()}
  form={guard}
  {saving}
  {error}
  saveLabel={force ? m.llm_server_save_anyway() : editing ? m.common_save() : m.common_add()}
  saveDisabled={!form.url.trim() || form.weight == null}
  saveDisabledHint={m.llm_server_endpoint_required()}
  maxWidth="max-w-lg"
  {onclose}
  onsave={save}
>
  <FormField label="URL" for="{uid}-url" help={editing ? m.llm_server_edit_url_help() : undefined}>
    <TextInput
      id="{uid}-url"
      bind:value={form.url}
      oninput={() => {
        force = false;
        preview = null;
      }}
      placeholder={editing ? undefined : 'http://vllm-2:8000' /* i18n-ok: an example address */}
      mono
    />
  </FormField>
  {#if needsKey}
    <FormField label={m.llm_server_server_key()} for="{uid}-key" help={m.llm_server_server_key_help()}>
      <TextInput id="{uid}-key" type="password" bind:value={form.api_key} />
      <SecretReferenceNote typed={form.api_key} />
    </FormField>
  {/if}
  <FormField label={m.llm_server_weight()} for="{uid}-weight" help={m.llm_server_weight_help()}>
    <NumberInput id="{uid}-weight" bind:value={form.weight} min={1} max={1000} />
  </FormField>

  {#if editing}
    <div class="grid grid-cols-2 gap-3">
      <FormField label={m.llm_server_requests_in_flight()} for="{uid}-inflight" help={m.llm_server_empty_server_value()}>
        <NumberInput id="{uid}-inflight" bind:value={form.max_in_flight} min={1} placeholder={serverValue(server.max_in_flight)} />
      </FormField>
      <FormField label={m.llm_server_engine_queue_allowed()} for="{uid}-waiting" help={m.llm_server_empty_server_value()}>
        <NumberInput id="{uid}-waiting" bind:value={form.waiting_threshold} min={0} placeholder={serverValue(server.waiting_threshold)} />
      </FormField>
    </div>
  {:else}
    <button type="button" onclick={() => void discover()} disabled={previewing || !form.url.trim()} class="btn-secondary">
      {previewing ? m.llm_server_asking() : m.llm_server_discover()}
    </button>
    {#if preview?.answered}
      <div class="space-y-1 text-xs text-(--text-secondary)" data-testid="discover-preview">
        <p>{preview.models.length === 1 ? m.llm_server_lists_one() : m.llm_server_lists_other({ count: preview.models.length })}</p>
        <ul class="list-disc pl-4">
          {#each preview.models as model, i (i)}
            <li><span class="font-mono">{model.upstream_model}</span>: {model.status === 'new' ? m.llm_server_status_new() : m.llm_server_status_matches()}</li>
          {/each}
        </ul>
        {#if preview.not_listed.length > 0}
          <p>{m.llm_server_does_not_list()} <span class="font-mono">{preview.not_listed.join(', ')}</span>: {m.llm_server_stay_on_others()}</p>
        {/if}
      </div>
    {:else if preview}
      <Callout severity="info" title={m.llm_server_cannot_list()}>
        {m.llm_server_cannot_list_text({ reason: preview.reason ?? m.llm_server_no_answer() })}
      </Callout>
    {/if}
  {/if}
</FormModal>
