<script lang="ts">
  // Which secrets of the declared stores one organization may use: the platform's
  // administrator adds and removes them.
  import { onMount } from 'svelte';
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import { ask } from '#lib/ask.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { referencePrefix } from '#lib/secretReference.js';
  import { toast } from '#lib/toast.svelte.js';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';

  type Grant = components['schemas']['SecretStoreGrant'];
  type Store = components['schemas']['SecretStore'];

  let { tenantId, tenantName }: { tenantId: string; tenantName: string } = $props();

  let grants = $state<Grant[]>([]);
  let stores = $state<Store[]>([]);
  let loading = $state(true);
  let failure = $state('');

  const form = useDirtyForm();
  let adding = $state(false);
  let saving = $state(false);
  let refused = $state('');
  let store = $state('');
  let prefix = $state('');
  let wholeStore = $state(false);

  async function load() {
    const path = { tenant_id: tenantId };
    try {
      const [rows, declared] = await Promise.all([
        fetchAllPages<Grant>((offset, limit) =>
          adminApi.GET('/api/v1/admin/global/tenants/{tenant_id}/secret-store-grants', { params: { path, query: { offset, limit } } })),
        adminApi.GET('/api/v1/admin/global/secret-stores'),
      ]);
      grants = rows;
      stores = declared.data?.stores ?? [];
      failure = declared.error ? extractError(declared.error) : '';
    } catch (e: unknown) {
      failure = extractError(e);
    }
    loading = false;
  }
  onMount(load);

  function open() {
    store = (stores.find((s) => !s.problem) ?? stores[0])?.name ?? '';
    prefix = refused = '';
    wholeStore = false;
    form.markClean();
    adding = true;
  }
  function changed() {
    form.markDirty();
    refused = '';
  }
  function close() {
    form.markClean();
    adding = false;
  }

  async function add() {
    saving = true;
    refused = '';
    const { error } = await adminApi.POST('/api/v1/admin/global/tenants/{tenant_id}/secret-store-grants', {
      params: { path: { tenant_id: tenantId } },
      body: wholeStore ? { store, whole_store: true } : { store, prefix: prefix.trim(), whole_store: false },
    });
    saving = false;
    if (error) {
      refused = extractError(error);
      return;
    }
    close();
    toast.success(m.secret_grants_added());
    await load();
  }

  async function remove(grant: Grant) {
    const name = referencePrefix(grant.store, grant.prefix);
    if (!(await ask({ title: m.secret_grants_remove_title(), message: m.secret_grants_remove_body({ name, tenant: tenantName }), confirmLabel: m.common_remove(), destructive: true }))) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/global/tenants/{tenant_id}/secret-store-grants/{id}', {
      params: { path: { tenant_id: tenantId, id: grant.id } },
    });
    if (error) toast.error(m.secret_grants_remove_failed(), { body: extractError(error) });
    else toast.success(m.secret_grants_removed());
    await load();
  }
</script>

<div class="mb-4 flex items-start justify-between gap-6">
  <p class="max-w-2xl text-sm text-(--text-secondary)">{m.secret_grants_intro()}</p>
  {#if stores.length > 0}
    <button type="button" onclick={open} class="btn-primary shrink-0">{m.secret_grants_add_plus()}</button>
  {/if}
</div>
<ListCard
  {loading}
  error={failure}
  errorTitle={m.secret_grants_load_failed()}
  onretry={() => void load()}
  empty={grants.length === 0}
  emptyTitle={m.secret_grants_none()}
  emptyBody={stores.length === 0 ? m.secret_stores_none_body() : m.secret_grants_none_body()}
  label={m.secret_grants_title()}
>
  {#each grants as grant (grant.id)}
    {const name = $derived(referencePrefix(grant.store, grant.prefix))}
    <ListRow testid="secret-grant" {name} description={grant.kind ? undefined : m.secret_grants_store_gone()} off={!grant.kind}>
      {#snippet badges()}
        {#if grant.kind}<TagBadge>{grant.kind}</TagBadge>{/if}
        {#if grant.whole_store}<TagBadge>{m.secret_grants_whole_store()}</TagBadge>{/if}
      {/snippet}
      {#snippet actions()}
        <RowMenu {name} actions={[{ label: m.common_remove(), run: () => void remove(grant), danger: true }]} />
      {/snippet}
    </ListRow>
  {/each}
</ListCard>

<FormModal open={adding} title={m.secret_grants_add()} {form} {saving} error={refused} saveLabel={m.common_add()} onclose={close} onsave={add}
  saveDisabled={!wholeStore && !prefix.trim()} saveDisabledHint={m.secret_grants_prefix_missing()} maxWidth="max-w-lg">
  <FormField label={m.secret_grants_store()} for="grant-store">
    <SelectInput id="grant-store" bind:value={store} onchange={changed}>
      {#each stores as s (s.name)}<option value={s.name}>{s.name} ({s.kind}){s.problem ? ` · ${m.secret_stores_state_unusable()}` : ''}</option>{/each}
    </SelectInput>
  </FormField>
  <ToggleSetting label={m.secret_grants_whole_store()} description={m.secret_grants_whole_store_help()} bind:value={wholeStore} onValueChange={changed} />
  {#if !wholeStore}
    <FormField label={m.secret_grants_prefix()} for="grant-prefix" help={m.secret_grants_prefix_help()}>
      <TextInput id="grant-prefix" bind:value={prefix} oninput={changed} mono autocomplete="off" spellcheck="false" placeholder="acme/prod" />
    </FormField>
  {/if}
  <FormError severity="warning" message={m.secret_grants_warning()} />
</FormModal>
