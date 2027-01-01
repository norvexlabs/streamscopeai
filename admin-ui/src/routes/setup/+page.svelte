<script lang="ts">
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import { fromAction } from 'svelte/attachments';
  import { enhance } from '$app/forms';
  import '../../app.css';
  import BrandHeader from '#lib/components/BrandHeader.svelte';
  import SourceLink from '#lib/components/SourceLink.svelte';
  import LocaleSelector from '#lib/components/LocaleSelector.svelte';
  import { m } from '#lib/paraglide/messages.js';

  let { form } = $props();
  let loading = $state(false);
</script>

<div class="fixed top-4 right-4 z-10">
  <LocaleSelector />
</div>
<div class="min-h-screen flex items-center justify-center bg-(--bg-primary)">
  <div class="w-full max-w-sm">
    <!-- Logo -->
    <BrandHeader subtitle={m.setup_title()} />

    <!-- Setup card -->
    <div class="card p-6">
      <h2 class="text-lg font-semibold text-(--text-primary) mb-2">{m.setup_heading()}</h2>
      <p class="text-sm text-(--text-secondary) mb-6">{m.setup_intro()}</p>

      <FormError message={form?.error} class="mb-4" />

      <form
        method="POST"
        {@attach fromAction(enhance, () => () => {
          loading = true;
          return async ({ update }) => {
            loading = false;
            await update();
          };
        })}
      >
        <div class="space-y-4">
          <FormField label={m.login_email()} for="email">
            <TextInput id="email" name="email" type="email" required autocomplete="email" value={form?.email || ''} />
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
    <div class="mt-6"><SourceLink /></div>
  </div>
</div>
