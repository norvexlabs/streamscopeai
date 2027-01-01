<script lang="ts">
  // The secrets of the platform's secret stores that this organization may use, and a
  // form that says whether a reference works.
  import { onMount } from 'svelte';
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import type { components } from '#lib/generated/api-types.js';
  import { referencePattern } from '#lib/secretReference.js';
  import Callout from '#lib/components/Callout.svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';

  type Grant = components['schemas']['SecretStoreGrant'];
  type Check = components['schemas']['SecretReferenceCheck'];

  let grants = $state<Grant[]>([]);
  let loading = $state(true);
  let failure = $state('');

  let reference = $state('');
  let checking = $state(false);
  let refused = $state('');
  let answer = $state<Check | null>(null);

  async function load() {
    try {
      grants = await fetchAllPages<Grant>((offset, limit) =>
        adminApi.GET('/api/v1/admin/secret-stores', { params: { query: { offset, limit } } }));
      failure = '';
    } catch (e: unknown) {
      failure = extractError(e);
    }
    loading = false;
  }
  onMount(load);

  async function check(event: SubmitEvent) {
    event.preventDefault();
    checking = true;
    refused = '';
    answer = null;
    const { data, error } = await adminApi.POST('/api/v1/admin/secret-stores/actions/check', { body: { reference } });
    checking = false;
    if (error) refused = extractError(error);
    else if (data) answer = data;
  }
</script>

<div class="space-y-6">
  <Callout severity="info" title={m.secret_stores_title()}>
    <RichText text={m.secret_stores_tenant_intro()} />
  </Callout>

  <section aria-labelledby="allowed-secrets-title">
    <h2 id="allowed-secrets-title" class="mb-3 text-sm font-semibold text-(--text-primary)">{m.secret_grants_title()}</h2>
    <ListCard
      {loading}
      error={failure}
      errorTitle={m.secret_grants_load_failed()}
      onretry={() => void load()}
      empty={grants.length === 0}
      emptyTitle={m.secret_grants_tenant_none()}
      emptyBody={m.secret_grants_tenant_none_body()}
      label={m.secret_grants_title()}
    >
      {#each grants as grant (grant.id)}
        <ListRow
          testid="secret-grant"
          name={referencePattern(grant)}
          description={grant.kind ? undefined : m.secret_grants_store_gone()}
          off={!grant.kind}
        >
          {#snippet badges()}
            {#if grant.kind}<TagBadge>{grant.kind}</TagBadge>{/if}
            {#if grant.whole_store}<TagBadge>{m.secret_grants_whole_store()}</TagBadge>{/if}
          {/snippet}
        </ListRow>
      {/each}
    </ListCard>
  </section>

  {#if grants.length > 0}
    <form class="card space-y-3 p-5" onsubmit={check}>
      <FormField label={m.secret_check_label()} for="secret-check" help={m.secret_check_help()}>
        <TextInput id="secret-check" bind:value={reference} oninput={() => { answer = null; refused = ''; }} mono autocomplete="off" spellcheck="false" placeholder="secret://main/acme/openai#key" />
      </FormField>
      {#if refused}
        <FormError message={refused} />
      {:else if answer?.works}
        <FormError severity="success" message={answer.version ? m.secret_check_works_version({ version: answer.version }) : m.secret_check_works()} />
      {:else if answer}
        <FormError severity="warning" message={m.secret_check_fails({ reason: answer.reason ?? '' })} />
      {/if}
      <button type="submit" class="btn-primary" disabled={checking || !reference.trim()}>{checking ? m.secret_check_running() : m.secret_check_run()}</button>
    </form>
  {/if}
</div>
