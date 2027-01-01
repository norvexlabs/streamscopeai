<script lang="ts">
  import { goto } from '$app/navigation';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import type { WorkspaceSummary } from '#lib/api-types.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { formatNumber } from '#lib/formatters.js';
  import { thref } from '#lib/tenant.js';
  import { m } from '#lib/paraglide/messages.js';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import Page from '#lib/components/page/Page.svelte';
  import type { PageProps } from './$types';

  let { params }: PageProps = $props();
  const slug = $derived(params.slug);

  let workspaces = $state<WorkspaceSummary[]>([]);
  let loading = $state(true);
  let failure = $state('');

  async function load() {
    try {
      workspaces = await fetchAllPages<WorkspaceSummary>((offset, limit) =>
        adminApi.GET('/api/v1/admin/workspaces', { params: { query: { offset, limit } } }));
      failure = '';
    } catch (e: unknown) {
      failure = extractError(e);
    }
    loading = false;
  }
  $effect(() => void load());

  const form = useDirtyForm();
  let creating = $state(false);
  let saving = $state(false);
  let draft = $state({ name: '', description: '' });
  let createError = $state('');

  function openCreate() {
    draft = { name: '', description: '' };
    createError = '';
    form.markClean();
    creating = true;
  }

  async function create() {
    saving = true;
    createError = '';
    const { data, error } = await adminApi.POST('/api/v1/admin/workspaces', {
      body: { name: draft.name.trim(), description: draft.description.trim() || undefined },
    });
    saving = false;
    if (error) {
      createError = extractError(error, m.ws_list_err_create());
      return;
    }
    form.markClean();
    creating = false;
    await goto(thref(slug, `/workspaces/${data.id}`));
  }

  /** The workspaces the gateway keeps for itself, by what each is for. */
  const ROLE: Partial<Record<WorkspaceSummary['role'], () => string>> = {
    default: m.common_default,
    agent: m.ws_list_agent,
    inline: () => 'Inline AI', // i18n-ok: a product name
  };

  /** The workspace's own tool policy, when it does not follow the Default's. */
  function toolPolicy(ws: WorkspaceSummary): string | null {
    const own = ws.assigned_profiles.find((p) => p.kind === 'tools');
    if (!own) return null;
    return own.profile_id ? m.ws_list_tools({ name: own.name ?? '' }) : m.ws_list_tools_off();
  }
</script>

<Page title={m.common_workspaces()} subtitle={m.ws_list_subtitle()}>
  {#snippet actions()}
    <button type="button" onclick={openCreate} class="btn-primary">{m.ws_list_new()}</button>
  {/snippet}

  <ListCard
    {loading}
    error={failure}
    errorTitle={m.ws_list_err_load()}
    onretry={() => void load()}
    empty={workspaces.length === 0}
    emptyTitle={m.ws_list_empty()}
    emptyBody={m.ws_list_empty_body()}
  >
    {#each workspaces as ws (ws.id)}
      {const role = $derived(ROLE[ws.role])}
      {const tools = $derived(toolPolicy(ws))}
      <ListRow testid="workspace-row" name={ws.name} href={thref(slug, `/workspaces/${ws.id}`)} description={ws.description}>
        {#snippet badges()}
          {#if role}<TagBadge color="blue">{role()}</TagBadge>{/if}
          {#if tools}<TagBadge color="teal">{tools}</TagBadge>{/if}
        {/snippet}
        {#snippet figures()}
          <span>{ws.member_count === 1 ? m.ws_list_members_one() : m.ws_list_members_other({ count: formatNumber(ws.member_count) })}</span>
          <span>{ws.provider_count === 1 ? m.ws_list_providers_one() : m.ws_list_providers_other({ count: formatNumber(ws.provider_count) })}</span>
          <span>{ws.mcp_server_count === 1 ? m.ws_list_mcp_one() : m.ws_list_mcp_other({ count: formatNumber(ws.mcp_server_count) })}</span>
        {/snippet}
      </ListRow>
    {/each}
  </ListCard>
</Page>

<FormModal
  open={creating}
  title={m.ws_list_new_title()}
  {form}
  error={createError}
  {saving}
  saveLabel={m.common_create()}
  saveDisabled={!draft.name.trim()}
  saveDisabledHint={m.form_name_required()}
  onclose={() => (creating = false)}
  onsave={create}
>
  <FormField label={m.common_name()} for="ws-new-name">
    <TextInput id="ws-new-name" bind:value={draft.name} oninput={form.markDirty} placeholder={m.ws_list_name_example()} />
  </FormField>
  <FormField label={m.common_description()} for="ws-new-description">
    <TextInput id="ws-new-description" bind:value={draft.description} oninput={form.markDirty} placeholder={m.common_optional()} />
  </FormField>
</FormModal>
