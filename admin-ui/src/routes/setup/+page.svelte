<script lang="ts">
  import FormError from '#lib/components/forms/FormError.svelte';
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

      {#if form?.error}
        <FormError message={form.error} class="mb-4" />
      {/if}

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
          <div>
            <label for="email" class="block text-sm font-medium text-(--text-secondary) mb-1.5">{m.login_email()}</label>
            <input id="email" name="email" type="email" required autocomplete="email"
              value={form?.email || ''}
              class="w-full px-3 py-2 rounded-lg bg-(--bg-primary) border border-(--border)
                     text-(--text-primary) text-sm
                     focus:outline-hidden focus:border-(--accent)
                     transition-colors" />
          </div>

          <div>
            <label for="password" class="block text-sm font-medium text-(--text-secondary) mb-1.5">{m.login_password()}</label>
            <input id="password" name="password" type="password" required autocomplete="new-password"
              class="w-full px-3 py-2 rounded-lg bg-(--bg-primary) border border-(--border)
                     text-(--text-primary) text-sm
                     focus:outline-hidden focus:border-(--accent)
                     transition-colors" />
          </div>

          <div>
            <label for="confirm" class="block text-sm font-medium text-(--text-secondary) mb-1.5">{m.account_password_confirm()}</label>
            <input id="confirm" name="confirm" type="password" required autocomplete="new-password"
              class="w-full px-3 py-2 rounded-lg bg-(--bg-primary) border border-(--border)
                     text-(--text-primary) text-sm
                     focus:outline-hidden focus:border-(--accent)
                     transition-colors" />
          </div>

          <button type="submit" disabled={loading}
            class="w-full py-2.5 rounded-lg bg-(--accent) text-(--accent-fg) text-sm font-medium
                   hover:bg-(--accent-hover) transition-colors
                   disabled:opacity-50 disabled:cursor-not-allowed">
            {#if loading}{m.account_creating()}{:else}{m.account_create()}{/if}
          </button>
        </div>
      </form>
    </div>
    <div class="mt-6"><SourceLink /></div>
  </div>
</div>
