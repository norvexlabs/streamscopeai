<script lang="ts">
  // The secret stores the deployment declares, and whether each answers.
  import { onMount } from 'svelte';
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { withUnit } from '#lib/formatters.js';
  import type { components } from '#lib/generated/api-types.js';
  import Callout from '#lib/components/Callout.svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';

  type Stores = components['schemas']['SecretStores'];

  let stores = $state<Stores | null>(null);
  let failure = $state('');

  async function load() {
    const { data, error } = await adminApi.GET('/api/v1/admin/global/secret-stores');
    failure = error ? extractError(error) : '';
    if (data) stores = data;
  }
  onMount(load);

  function every(secs: number): string {
    return secs < 60 ? withUnit(secs, 's') : withUnit(Math.round(secs / 60), 'min');
  }
</script>

<div class="space-y-6">
  <Callout severity="info" title={m.secret_stores_title()}>
    <p>{m.secret_stores_intro()}</p>
    <p class="mt-1">{m.secret_stores_intro_grant()}</p>
  </Callout>

  {#each stores?.problems ?? [] as problem (problem)}
    <Callout severity="error" title={m.secret_stores_problem()}>{problem}</Callout>
  {/each}

  <ListCard
    loading={stores === null}
    error={failure}
    errorTitle={m.secret_stores_load_failed()}
    onretry={() => void load()}
    empty={stores?.stores.length === 0}
    emptyTitle={m.secret_stores_none()}
    emptyBody={m.secret_stores_none_body()}
    label={m.secret_stores_title()}
  >
    {#each stores?.stores ?? [] as store (store.name)}
      {const wrong = $derived(store.problem ?? store.failing)}
      <ListRow testid="secret-store" name={store.name} description={wrong}>
        {#snippet badges()}
          <TagBadge>{store.kind}</TagBadge>
          {#if store.problem}
            <StatusChip label={m.secret_stores_state_unusable()} icon="blocked" tone="error" status="unusable" />
          {:else if store.failing}
            <StatusChip label={m.secret_stores_state_failing()} icon="triangleAlert" tone="warning" status="failing" />
          {:else if store.answers}
            <StatusChip label={m.secret_stores_state_answers()} icon="checkCircle" tone="success" status="answers" />
          {:else}
            <StatusChip label={m.secret_stores_state_unread()} icon="info" tone="neutral" status="unread" />
          {/if}
        {/snippet}
        {#snippet figures()}
          {#if store.refresh_secs}
            <span>{m.secret_stores_refresh({ every: every(store.refresh_secs) })}</span>
          {/if}
        {/snippet}
      </ListRow>
    {/each}
  </ListCard>
</div>
