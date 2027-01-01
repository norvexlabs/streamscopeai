<script lang="ts">
  // A server's own settings: its form, its model discovery, its delete.
  import SecretReferenceNote from '#lib/components/secrets/SecretReferenceNote.svelte';
  import { m } from '#lib/paraglide/messages.js';
  import { goto } from '$app/navigation';
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import { DECISION_FORMAT, UPSTREAM_FORMATS, UPSTREAM_TRANSPORTS } from '#lib/constants.js';
  import { discardAll, useDraft } from '#lib/draft.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import { PROVIDER_DEFAULTS } from '#lib/generated/providers.js';
  import { providerSeeds } from '#lib/provider-seeds.js';
  import {
    applyProvider,
    applyTransport,
    canModelSync,
    isEmptyPatch,
    providerPublishesModelList,
    serverForm,
    serverPatch,
    transportOwnsUrl,
    transportPassThroughOnly,
    urlRequired,
    type ProviderSeeds,
  } from '#lib/server-form.js';
  import { syncStatus } from '#lib/sync-status.js';
  import { thref } from '#lib/tenant.js';
  import { toast } from '#lib/toast.svelte.js';
  import ByokBadge from '#lib/components/ByokBadge.svelte';
  import Callout from '#lib/components/Callout.svelte';
  import ProviderIcon from '#lib/components/ProviderIcon.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import DateInput from '#lib/components/forms/DateInput.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import SaveRow from '#lib/components/forms/SaveRow.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import TransportHelp from '#lib/components/llm/TransportHelp.svelte';
  import UpstreamWriteError from '#lib/components/llm/UpstreamWriteError.svelte';
  import { untrack } from 'svelte';
  import { deleteServer } from './deletions.js';
  import { endpointsText, modelsText } from './names.js';

  interface Props {
    server: components['schemas']['ServerDetailResponse'];
    onendpoints: () => void;
    /** With the server as the save answered it. */
    onchanged: (saved?: components['schemas']['ServerResponse']) => Promise<void>;
  }
  let { server, onendpoints, onchanged }: Props = $props();

  let seeds = $state<ProviderSeeds>({});
  let saving = $state(false);
  let deleting = $state(false);
  let error = $state<{ message: string; code: string | null } | null>(null);

  void providerSeeds().then((s) => (seeds = s));

  const stored = $derived(serverForm(server));
  // The address of the first endpoint.
  const primaryUrl = $derived(server.upstream_url ?? '');
  const draft = useDraft(untrack(() => stored));
  // The page reads the server again after an endpoint was changed.
  $effect.pre(() => {
    const now = stored;
    untrack(() => draft.reread(now));
  });
  const form = $derived(draft.value);
  const ownsUrl = $derived(transportOwnsUrl(form.transport));
  // A server that can have replicas is addressed by its endpoints: a URL written here
  // would move the first of them. Judged on the transport picked, not on the stored one:
  // one that owns its URL brings the address back to this form.
  const addressIsEndpoints = $derived(server.transport === 'default' && !server.byok && !ownsUrl);
  const urlIsRequired = $derived(urlRequired(form, seeds, server.byok));
  const providerLabel = (value: string) => PROVIDER_DEFAULTS.find((p) => p.value === value)?.label ?? value;
  // An emptied address is refused, or, where the provider has a default, replaced by it.
  const problem = $derived(
    !form.name.trim() ? m.form_name_required() : !addressIsEndpoints && urlIsRequired && !form.upstream_url.trim() ? m.llm_server_address_required() : null,
  );
  // Discovery is about the stored server, never about a pick that is not saved.
  const discoverable = $derived(!server.byok && canModelSync(server));
  const lastSync = $derived(syncStatus(server));

  // The fields are frozen while it runs: the check of the upstream can take seconds.
  async function save(force = false) {
    error = null;
    const sent = draft.snapshot();
    const patch = serverPatch(draft.stored, sent);
    if (isEmptyPatch(patch)) {
      draft.discard();
      toast.success(m.llm_server_saved());
      return;
    }
    saving = true;
    const { data, error: refused } = await adminApi.PATCH('/api/v1/admin/servers/{id}', {
      params: { path: { id: server.id } },
      body: { ...patch, force: force || undefined },
    });
    saving = false;
    if (refused || !data) {
      error = { message: extractError(refused, m.llm_server_save_failed()), code: extractErrorCode(refused) };
      return;
    }
    toast.success(m.llm_server_saved());
    draft.seed(serverForm(data));
    await onchanged(data);
  }

  async function saveAutoSync(next: boolean): Promise<boolean> {
    const { error: refused } = await adminApi.PATCH('/api/v1/admin/servers/{id}', {
      params: { path: { id: server.id } },
      body: { auto_sync_enabled: next },
    });
    if (refused) {
      toast.error(m.llm_server_autosync_failed(), { body: extractError(refused) });
      return false;
    }
    await onchanged();
    return true;
  }

  async function remove() {
    deleting = true;
    const tab = server.byok ? 'passthrough' : 'upstream';
    const deleted = await deleteServer(server);
    deleting = false;
    if (!deleted) return;
    // Nothing is left to save, on any tab: the leave guard has nothing to ask.
    discardAll();
    await goto(thref(page.params.slug ?? '', `/gateways/llm?tab=${tab}`));
  }
</script>

<div class="max-w-2xl space-y-4" data-testid="server-settings">
  <section class="card space-y-4 p-5">
    <div class="flex flex-wrap items-center gap-2">
      <ProviderIcon name={server.provider} size="lg" className="text-(--text-secondary)" />
      <h2 class="text-base font-semibold text-(--text-primary)">{providerLabel(server.provider)}</h2>
      {#if server.byok}
        <ByokBadge title={m.llm_wizard_byok_badge()} />
      {:else if server.has_credential}
        <StatusChip label={m.llm_server_credential_set()} icon="key" tone="success" title={m.llm_server_credential_set_title()} status="credential" />
      {:else}
        <StatusChip label={m.llm_server_no_credential()} icon="triangleAlert" tone="warning" title={m.llm_server_no_credential_title()} status="no_credential" />
      {/if}
      {#if !server.enabled}<StatusChip label={m.common_disabled()} icon="blocked" tone="neutral" status="disabled" />{/if}
    </div>

    <FormField label={m.common_name()} for="srv-name">
      <TextInput id="srv-name" bind:value={form.name} disabled={saving} />
    </FormField>

    <FormField label={m.common_provider()} for="srv-provider">
      <SelectInput
        id="srv-provider"
        value={form.provider}
        disabled={saving}
        onchange={(e) => (draft.value = applyProvider(form, e.currentTarget.value, seeds, addressIsEndpoints))}
      >
        {#each PROVIDER_DEFAULTS as p (p.value)}<option value={p.value}>{p.label}</option>{/each}
      </SelectInput>
    </FormField>

    {#if addressIsEndpoints}
      <FormField label={m.common_address()}>
        <div class="flex flex-wrap items-baseline gap-2 rounded-lg border border-(--border) bg-(--bg-primary)/50 px-2.5 py-1.5">
          <span class="font-mono text-xs break-all text-(--text-primary)">{primaryUrl || '--'}</span>
          <TagBadge color="blue">{m.llm_server_primary()}</TagBadge>
          <button type="button" onclick={onendpoints} class="ml-auto text-xs font-medium text-(--accent) hover:text-(--accent-hover)" data-testid="to-endpoints"
            >{endpointsText(server.endpoint_count)} →</button
          >
        </div>
      </FormField>
      {#if form.provider !== stored.provider}
        <Callout severity="warning" title={m.llm_server_old_address()}>
          {m.llm_server_old_address_text({ url: primaryUrl, provider: providerLabel(form.provider) })}
        </Callout>
      {/if}
    {:else}
      <FormField label={m.common_address()} for="srv-url" help={m.llm_server_address_help()}>
        <TextInput
          id="srv-url"
          bind:value={form.upstream_url}
          mono
          disabled={saving}
          placeholder={urlIsRequired ? m.llm_wizard_url_placeholder() : m.llm_server_provider_default()}
        />
      </FormField>
    {/if}

    {#if !server.byok}
      <FormField
        label={form.transport === 'azure_openai_entra' ? m.llm_wizard_entra_credential() : m.common_api_key()}
        for="srv-key"
        help={m.llm_server_key_help()}
      >
        <TextInput id="srv-key" bind:value={form.api_key} type="password" disabled={saving} placeholder={m.llm_server_key_placeholder()} />
        <SecretReferenceNote reference={server.credential_reference} typed={form.api_key} />
      </FormField>
      <FormField label={m.llm_server_expiry()} for="srv-expiry" help={m.llm_server_expiry_help()}>
        <DateInput id="srv-expiry" bind:value={form.expires_on} disabled={saving || (!server.has_credential && !form.api_key)} />
      </FormField>
    {/if}

    <FormField label={m.common_transport()} for="srv-transport">
      <SelectInput id="srv-transport" value={form.transport} disabled={saving} onchange={(e) => (draft.value = applyTransport(form, e.currentTarget.value, seeds))}>
        {#each UPSTREAM_TRANSPORTS as t (t.value)}
          <option value={t.value} disabled={!server.byok && transportPassThroughOnly(t.value)}>{t.label}</option>
        {/each}
      </SelectInput>
      <TransportHelp transport={form.transport} />
    </FormField>

    <FormField
      label={m.llm_wizard_protocol()}
      for="srv-format"
      help={form.upstream_api_format === DECISION_FORMAT ? m.llm_wizard_protocol_decision_help() : m.llm_wizard_protocol_help()}
    >
      <SelectInput id="srv-format" bind:value={form.upstream_api_format} disabled={saving}>
        {#each UPSTREAM_FORMATS as f (f.value)}<option value={f.value}>{f.label}</option>{/each}
      </SelectInput>
    </FormField>

    {#if !ownsUrl && form.upstream_api_format !== DECISION_FORMAT}
      <FormField label={m.llm_wizard_chat_path()} for="srv-path" help={m.llm_server_chat_path_help()}>
        <TextInput id="srv-path" bind:value={form.chat_endpoint_path} mono disabled={saving} placeholder="/v1/chat/completions" />
      </FormField>
    {/if}

    {#if error}
      <UpstreamWriteError message={error.message} code={error.code} retryLabel={m.llm_server_save_anyway()} busy={saving} onretry={() => void save(true)} />
    {/if}
    <div data-testid="save-server">
      <SaveRow {draft} {saving} ondiscard={() => (error = null)} {problem} onsave={() => void save()} />
    </div>
  </section>

  <section class="card space-y-3 p-5">
    <h2 class="text-base font-semibold text-(--text-primary)">{m.llm_server_discovery()}</h2>
    {#if server.byok}
      <p class="text-xs text-(--text-secondary)">{m.llm_server_discovery_byok()}</p>
    {:else if !discoverable}
      <p class="text-xs text-(--text-secondary)">
        {#if !providerPublishesModelList(server.provider)}
          {m.llm_server_no_list_provider({ provider: providerLabel(server.provider) })}
        {:else}
          {m.llm_server_no_list_transport({ transport: UPSTREAM_TRANSPORTS.find((t) => t.value === server.transport)?.label ?? server.transport })}
        {/if}
        {m.llm_server_add_by_name()}
      </p>
    {:else}
      <ToggleSetting label={m.llm_server_autosync()} description={m.llm_server_autosync_help()} value={server.auto_sync_enabled} save={saveAutoSync} />
      {#if lastSync && !lastSync.ok}
        <Callout severity="error" title={m.llm_server_discovery_failed()}>{m.llm_server_discovery_failed_text({ detail: lastSync.detail })}</Callout>
      {/if}
      <p class="text-xs text-(--text-secondary)" data-testid="server-last-sync">
        {m.llm_server_last_run({ when: lastSync ? lastSync.label : m.llm_server_never() })}
      </p>
    {/if}
  </section>

  {#if !server.is_builtin}
    <section class="card space-y-3 p-5">
      <h2 class="text-base font-semibold text-(--text-primary)">{m.llm_server_delete_title()}</h2>
      <p class="text-xs text-(--text-secondary)">
        {m.llm_server_delete_text({ endpoints: endpointsText(server.endpoint_count), models: modelsText(server.model_count) })}
        {#if server.byok}{m.llm_server_delete_byok()}{/if}
      </p>
      <button type="button" onclick={() => void remove()} disabled={deleting} data-testid="delete-server" class="btn-secondary">
        {deleting ? m.common_deleting() : m.llm_server_delete()}
      </button>
    </section>
  {/if}
</div>
