<script lang="ts">
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import { fromAction } from 'svelte/attachments';
  import { enhance } from '$app/forms';
  import BrandHeader from '#lib/components/BrandHeader.svelte';
  import SourceLink from '#lib/components/SourceLink.svelte';
  import { m } from '#lib/paraglide/messages.js';

  type FormState = {
    error?: string;
    slug?: string;
  };

  interface Props {
    variant: 'admin' | 'portal';
    form?: FormState | null;
  }

  let { variant, form }: Props = $props();
  let slug = $state('');

  const subtitle = $derived(variant === 'admin' ? m.login_subtitle_admin() : m.login_subtitle_portal());
  const orgLabel = $derived(m.login_organization());
</script>

<div class="min-h-screen flex items-center justify-center bg-(--bg-primary)">
  <div class="w-full max-w-sm">
    <BrandHeader {subtitle} />

    <div class="card p-6">
      <h2 class="text-lg font-semibold text-(--text-primary) mb-6">{m.login_sign_in()}</h2>

      <FormError message={form?.error} class="mb-4" />

      <form method="POST" {@attach fromAction(enhance)}>
        <div class="space-y-4">
          <FormField label={orgLabel} for="slug">
            <TextInput id="slug" name="slug" type="text" required autofocus bind:value={slug} placeholder={m.login_org_slug_placeholder()} />
          </FormField>
          <button type="submit" class="btn-primary w-full">
            {m.login_continue()}
          </button>
        </div>
      </form>
    </div>
    <div class="mt-6"><SourceLink /></div>
  </div>
</div>
