<script lang="ts">
  // The LLM the experts of one profile ask: the organisation's on the Default, which
  // is changed with the definitions; on any other, its own or the organisation's.
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { useDraft } from '#lib/draft.svelte.js';
  import type { AgentModels } from '#lib/expertModels.js';
  import { m } from '#lib/paraglide/messages.js';
  import { thref } from '#lib/tenant.js';
  import { toast } from '#lib/toast.svelte.js';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import AgentModelSelect from '#lib/components/decision/AgentModelSelect.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import SaveRow from '#lib/components/forms/SaveRow.svelte';

  interface Props {
    profileId: string;
    isDefault: boolean;
    /** The stored LLM; empty for the organisation's. Read before this is shown. */
    stored: string;
    organisation: string;
    models: AgentModels;
    onsaved: (model: string) => void;
    /** Reads the list of models again. */
    onretry: () => void;
  }
  let { profileId, isDefault, stored, organisation, models, onsaved, onretry }: Props = $props();

  // svelte-ignore state_referenced_locally
  const draft = useDraft({ model: stored });
  let saving = $state(false);
  let refused = $state('');

  async function save() {
    saving = true;
    const sent = draft.snapshot();
    const { data, error } = await adminApi.PATCH('/api/v1/admin/profiles/{id}/expert', {
      params: { path: { id: profileId } },
      body: { model: sent.model || null },
    });
    saving = false;
    refused = error ? extractError(error) : '';
    if (!data) return;
    const model = data.model ?? '';
    draft.saved(sent, { model });
    toast.success(m.guardrail_profile_saved());
    onsaved(model);
  }
</script>

<section class="card p-5">
  {#if models.error}<div class="mb-4"><ReadFailure title={m.expert_profile_models_failed()} error={models.error} {onretry} /></div>{/if}
  {#if isDefault}
    <h2 class="text-sm font-semibold text-(--text-primary)">LLM</h2>
    <p class="mt-1 text-sm text-(--text-primary)" data-testid="organisation-llm">
      {m.expert_profile_org_llm({ model: organisation })}
      <a href={thref(page.params.slug ?? '', '/experts?tab=experts')} class="text-(--accent) hover:underline">{m.expert_profile_change_llm()}</a>
    </p>
  {:else}
    <div class="max-w-xl">
      <FormField label="LLM" for="profile-llm" help={m.expert_profile_llm_help()}>
        <AgentModelSelect
          id="profile-llm"
          bind:value={draft.value.model}
          models={models.llm}
          loaded={models.loaded}
          disabled={saving}
          emptyLabel={m.expert_profile_org_default({ model: organisation })}
        />
      </FormField>
    </div>
    <FormError class="mt-3" message={refused} />
    <SaveRow {draft} {saving} onsave={() => void save()} ondiscard={() => (refused = '')} />
  {/if}
</section>
