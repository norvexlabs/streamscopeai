<script lang="ts">
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import { fromAction } from 'svelte/attachments';
  import { enhance } from '$app/forms';
  import { page } from '$app/state';
  import '../../../app.css';
  import BrandHeader from '#lib/components/BrandHeader.svelte';
  import SourceLink from '#lib/components/SourceLink.svelte';
  import LocaleSelector from '#lib/components/LocaleSelector.svelte';
  import { m } from '#lib/paraglide/messages.js';

  let { data, form } = $props();
  let loading = $state(false);
</script>

<div class="fixed top-4 right-4 z-10">
  <LocaleSelector />
</div>
<div class="min-h-screen flex items-center justify-center bg-(--bg-primary)">
  <div class="w-full max-w-sm">
    <BrandHeader subtitle={m.invite_title()} />

    {#if data.addressRefused}
      <div class="card p-6 text-center">
        <p class="text-(--text-primary) font-medium mb-2">{m.invite_network_title()}</p>
        <p class="text-sm text-(--text-secondary)">
          {m.invite_network_body()}
        </p>
      </div>
    {:else if data.unavailable}
      <div class="card p-6 text-center">
        <p class="text-(--text-primary) font-medium mb-2">{m.invite_unavailable_title()}</p>
        <p class="text-sm text-(--text-secondary) mb-4">{m.invite_unavailable_body()}</p>
        <a href={page.url.pathname} data-sveltekit-reload class="btn-secondary inline-block">{m.common_retry()}</a>
      </div>
    {:else if !data.invite?.valid}
      <div class="card p-6 text-center">
        <p class="text-(--text-primary) font-medium mb-2">{m.invite_invalid_title()}</p>
        <p class="text-sm text-(--text-secondary)">{m.invite_invalid_body()}</p>
      </div>
    {:else}
      <div class="card p-6">
        <h2 class="text-lg font-semibold text-(--text-primary) mb-1">
          {m.invite_join({ tenant: data.invite.tenant_name })}
        </h2>
        <p class="text-sm text-(--text-secondary) mb-6">
          {m.invite_invited_as()} <span class="font-medium text-(--text-primary)">{data.invite.role === 'admin' ? m.tenants_role_admin() : data.invite.role === 'read_only' ? m.tenants_role_read_only() : data.invite.role}</span>
        </p>

        <FormError message={form?.error} class="mb-4" />

        <form method="POST" {@attach fromAction(enhance, () => () => {
          loading = true;
          return async ({ update }) => { loading = false; await update(); };
        })}>
          <div class="space-y-4">
            <FormField label={m.login_email()} for="email">
              <TextInput id="email" name="email" type="email" required autocomplete="email" value={form?.email || data.invite.email || ''} />
            </FormField>
            <FormField label={m.login_password()} for="password">
              <TextInput id="password" name="password" type="password" required autocomplete="new-password" />
            </FormField>
            <FormField label={m.account_password_confirm()} for="confirm">
              <TextInput id="confirm" name="confirm" type="password" required autocomplete="new-password" />
            </FormField>
            <button type="submit" disabled={loading} class="btn-primary w-full">
              {#if loading}{m.account_creating()}{:else}{m.account_create()}{/if}
            </button>
          </div>
        </form>
      </div>
    {/if}
    <div class="mt-6"><SourceLink /></div>
  </div>
</div>
