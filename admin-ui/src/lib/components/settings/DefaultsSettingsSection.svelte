<script lang="ts">
  import { adminApi } from '#lib/api-client.js';
  import { extractSettings, extractError, extractErrorCode, extractInheritedDefaults, updateSettings } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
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
    if (!URL_RE.test(value)) return 'Must be http(s)://host[:port], no path or trailing slash.';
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
      toast.error('Failed to save public URLs', { body: extractError(err), code: extractErrorCode(err) ?? undefined });
    } else if (data) {
      draft.savedChanges(sent, read(extractSettings(data)));
      const inh = extractInheritedDefaults(data);
      inheritedProxyUrl = inh.proxy_public_url ?? null;
      inheritedAdminUrl = inh.admin_public_url ?? null;
      inheritedApiUrl = inh.api_public_url ?? null;
      toast.success('Public URLs saved');
    }
    saving = false;
  }

  onMount(loadConfig);
</script>

<div class="space-y-4">
  <div>
    <h3 class="text-lg font-semibold text-(--text-primary)">Public URLs</h3>
    <p class="text-sm text-(--text-secondary) mt-1">
      {#if isSystemTenant}
        Platform defaults for every tenant. Customer tenants may override these on their own Defaults tab.
        Unset values cause dependent surfaces (Quickstart, MCP OAuth, CORS, invite links) to fail closed for any tenant that doesn't override.
      {:else}
        Per-tenant overrides layered over the platform defaults. Leave a field empty to inherit the default set on the system tenant.
      {/if}
    </p>
  </div>

  <StoredForm {loading} error={loadError} onretry={loadConfig}>
  <div class="card p-5 space-y-4">
    <FormField label="Proxy URL" for="proxy-public-url" error={proxyUrlError}>
      <TextInput
        id="proxy-public-url"
        bind:value={draft.value.proxy}
        type="url"
        placeholder={inheritedProxyUrl ? `e.g. ${inheritedProxyUrl}` : 'https://gw.example.com'}
        mono
      />
      {#snippet help()}
      {#if isSystemTenant}
        {#if !draft.value.proxy}
          <span class="text-xs text-(--warning)">Platform default unset — Quickstart, MCP OAuth, and MCP CORS fail closed for any tenant without its own override.</span>
        {:else}
          <span class="text-xs">Platform default — applies to every tenant without its own override.</span>
        {/if}
      {:else if inheritedProxyUrl && !draft.value.proxy}
        <span class="text-xs">
          Inheriting <code class="font-mono text-(--text-primary)">{inheritedProxyUrl}</code> from the platform default.
        </span>
      {:else if !inheritedProxyUrl && !draft.value.proxy}
        <span class="text-xs text-(--warning)">No platform default set — Quickstart, MCP OAuth, and CORS will fail closed for this tenant.</span>
      {/if}
      {/snippet}
    </FormField>

    <FormField label="Admin / Portal URL" for="admin-public-url" error={adminUrlError}>
      <TextInput
        id="admin-public-url"
        bind:value={draft.value.admin}
        type="url"
        placeholder={inheritedAdminUrl ? `e.g. ${inheritedAdminUrl}` : 'https://admin.example.com'}
        mono
      />
      {#snippet help()}
      {#if isSystemTenant}
        {#if !draft.value.admin}
          <span class="text-xs text-(--warning)">Platform default unset — login links, invite emails, and admin/portal CORS fail closed for any tenant without its own override.</span>
        {:else}
          <span class="text-xs">Platform default — applies to every tenant without its own override.</span>
        {/if}
      {:else if inheritedAdminUrl && !draft.value.admin}
        <span class="text-xs">
          Inheriting <code class="font-mono text-(--text-primary)">{inheritedAdminUrl}</code> from the platform default.
        </span>
      {:else if !inheritedAdminUrl && !draft.value.admin}
        <span class="text-xs text-(--warning)">No platform default set — login links, invite emails, and admin CORS will fail closed for this tenant.</span>
      {/if}
      {/snippet}
    </FormField>

    <FormField label="Admin-API URL" for="api-public-url" error={apiUrlError}>
      {#snippet hint()}<span class="normal-case tracking-normal">(public FQDN for scripts / CLIs)</span>{/snippet}
      <TextInput
        id="api-public-url"
        bind:value={draft.value.api}
        type="url"
        placeholder={inheritedApiUrl ? `e.g. ${inheritedApiUrl}` : 'https://api.example.com'}
        mono
      />
      {#snippet help()}
      {#if isSystemTenant}
        {#if !draft.value.api}
          <span class="text-xs">The FQDN external scripts and CLIs use to reach the admin-API. Caddy already serves it; set this so operators can copy the canonical URL.</span>
        {:else}
          <span class="text-xs">Platform default — the FQDN external scripts use to reach the admin-API.</span>
        {/if}
      {:else if inheritedApiUrl && !draft.value.api}
        <span class="text-xs">
          Inheriting <code class="font-mono text-(--text-primary)">{inheritedApiUrl}</code> from the platform default.
        </span>
      {:else if !inheritedApiUrl && !draft.value.api}
        <span class="text-xs">Not configured. Set on the system tenant to advertise the script-callable admin-API URL.</span>
      {/if}
      {/snippet}
    </FormField>

    <SaveRow
      {draft}
      {saving}
      onsave={handleSave}
      problem={proxyUrlError || adminUrlError || apiUrlError ? 'Correct the address marked above.' : null}
    />
  </div>
  </StoredForm>
</div>
