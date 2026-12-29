<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractSettings, extractError, extractErrorCode, extractInheritedDefaults, updateSettings } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import RichText from '#lib/components/RichText.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import SaveRow from '#lib/components/forms/SaveRow.svelte';
  import StoredForm from '#lib/components/forms/StoredForm.svelte';
  import { useDraft } from '#lib/draft.svelte.js';
  import { onMount } from 'svelte';

  let { isSystemTenant = false }: { isSystemTenant?: boolean } = $props();

  const draft = useDraft({ proxy: '', admin: '', api: '' });
  let inheritedProxyUrl = $state<string | null>(null);
  let inheritedAdminUrl = $state<string | null>(null);
  let inheritedApiUrl = $state<string | null>(null);
  const proxyUrlError = $derived(validateUrl(draft.value.proxy));
  const adminUrlError = $derived(validateUrl(draft.value.admin));
  const apiUrlError = $derived(validateUrl(draft.value.api));
  let loading = $state(true);
  let loadError = $state('');
  let saving = $state(false);

  const URL_RE = /^https?:\/\/[^/?#@:\s][^/?#@\s]*$/;
  function validateUrl(value: string): string {
    if (!value) return '';
    if (!URL_RE.test(value)) return m.settings_url_invalid();
    return '';
  }

  const read = (s: ReturnType<typeof extractSettings>) => ({
    proxy: s.proxy_public_url ?? '',
    admin: s.admin_public_url ?? '',
    api: s.api_public_url ?? '',
  });

  async function loadConfig() {
    loading = true;
    const { data, error: err } = await adminApi.GET('/api/v1/admin/settings');
    loadError = err ? extractError(err) : '';
    if (data) {
      const s = extractSettings(data);
      const inh = extractInheritedDefaults(data);
      draft.seed(read(s));
      inheritedProxyUrl = inh.proxy_public_url ?? null;
      inheritedAdminUrl = inh.admin_public_url ?? null;
      inheritedApiUrl = inh.api_public_url ?? null;
    }
    loading = false;
  }

  async function handleSave() {
    saving = true;
    const sent = draft.snapshot();
    const changes = draft.changes();
    const stored = { proxy: sent.proxy.trim(), admin: sent.admin.trim(), api: sent.api.trim() };
    const { data, error: err } = await updateSettings({
      ...('proxy' in changes && { proxy_public_url: stored.proxy || null }),
      ...('admin' in changes && { admin_public_url: stored.admin || null }),
      ...('api' in changes && { api_public_url: stored.api || null }),
    }, ['proxy_public_url', 'admin_public_url', 'api_public_url']);
    if (err) {
      toast.error(m.settings_url_save_failed(), { body: extractError(err), code: extractErrorCode(err) ?? undefined });
    } else if (data) {
      draft.savedChanges(sent, read(extractSettings(data)));
      const inh = extractInheritedDefaults(data);
      inheritedProxyUrl = inh.proxy_public_url ?? null;
      inheritedAdminUrl = inh.admin_public_url ?? null;
      inheritedApiUrl = inh.api_public_url ?? null;
      toast.success(m.settings_url_saved());
    }
    saving = false;
  }

  onMount(loadConfig);
</script>

<div class="space-y-4">
  <div>
    <h3 class="text-lg font-semibold text-(--text-primary)">{m.settings_url_title()}</h3>
    <p class="text-sm text-(--text-secondary) mt-1">
      {#if isSystemTenant}
        {m.settings_url_intro_system()}
      {:else}
        {m.settings_url_intro_tenant()}
      {/if}
    </p>
  </div>

  <StoredForm {loading} error={loadError} onretry={loadConfig}>
  <div class="card p-5 space-y-4">
    <FormField label={m.settings_url_proxy()} for="proxy-public-url" error={proxyUrlError}>
      <TextInput
        id="proxy-public-url"
        bind:value={draft.value.proxy}
        type="url"
        placeholder={inheritedProxyUrl ? m.settings_url_example({ url: inheritedProxyUrl }) : 'https://gw.example.com'}
        mono
      />
      {#snippet help()}
      {#if isSystemTenant}
        {#if !draft.value.proxy}
          <span class="text-xs text-(--warning)">{m.settings_url_proxy_unset()}</span>
        {:else}
          <span class="text-xs">{m.settings_url_applies()}</span>
        {/if}
      {:else if inheritedProxyUrl && !draft.value.proxy}
        <span class="text-xs">
          <RichText text={m.settings_url_inheriting({ url: inheritedProxyUrl })} codeClass="font-mono text-(--text-primary)" />
        </span>
      {:else if !inheritedProxyUrl && !draft.value.proxy}
        <span class="text-xs text-(--warning)">{m.settings_url_proxy_none()}</span>
      {/if}
      {/snippet}
    </FormField>

    <FormField label={m.settings_url_admin()} for="admin-public-url" error={adminUrlError}>
      <TextInput
        id="admin-public-url"
        bind:value={draft.value.admin}
        type="url"
        placeholder={inheritedAdminUrl ? m.settings_url_example({ url: inheritedAdminUrl }) : 'https://admin.example.com'}
        mono
      />
      {#snippet help()}
      {#if isSystemTenant}
        {#if !draft.value.admin}
          <span class="text-xs text-(--warning)">{m.settings_url_admin_unset()}</span>
        {:else}
          <span class="text-xs">{m.settings_url_applies()}</span>
        {/if}
      {:else if inheritedAdminUrl && !draft.value.admin}
        <span class="text-xs">
          <RichText text={m.settings_url_inheriting({ url: inheritedAdminUrl })} codeClass="font-mono text-(--text-primary)" />
        </span>
      {:else if !inheritedAdminUrl && !draft.value.admin}
        <span class="text-xs text-(--warning)">{m.settings_url_admin_none()}</span>
      {/if}
      {/snippet}
    </FormField>

    <FormField label={m.settings_url_api()} for="api-public-url" error={apiUrlError}>
      {#snippet hint()}<span class="normal-case tracking-normal">{m.settings_url_api_hint()}</span>{/snippet}
      <TextInput
        id="api-public-url"
        bind:value={draft.value.api}
        type="url"
        placeholder={inheritedApiUrl ? m.settings_url_example({ url: inheritedApiUrl }) : 'https://api.example.com'}
        mono
      />
      {#snippet help()}
      {#if isSystemTenant}
        {#if !draft.value.api}
          <span class="text-xs">{m.settings_url_api_unset()}</span>
        {:else}
          <span class="text-xs">{m.settings_url_api_applies()}</span>
        {/if}
      {:else if inheritedApiUrl && !draft.value.api}
        <span class="text-xs">
          <RichText text={m.settings_url_inheriting({ url: inheritedApiUrl })} codeClass="font-mono text-(--text-primary)" />
        </span>
      {:else if !inheritedApiUrl && !draft.value.api}
        <span class="text-xs">{m.settings_url_api_none()}</span>
      {/if}
      {/snippet}
    </FormField>

    <SaveRow
      {draft}
      {saving}
      onsave={handleSave}
      problem={proxyUrlError || adminUrlError || apiUrlError ? m.settings_url_correct() : null}
    />
  </div>
  </StoredForm>
</div>
