<script lang="ts">
  // The code of a program, checked by the gateway while it is typed.
  import { onDestroy } from 'svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { m } from '#lib/paraglide/messages.js';
  import Icon from '#lib/components/Icon.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import TextArea from '#lib/components/forms/TextArea.svelte';

  let { source = $bindable() }: { source: string } = $props();

  interface Verdict {
    /** The code it is about: it says nothing of any other. */
    source: string;
    /** `unchecked`: the check itself failed. */
    result: 'valid' | 'refused' | 'unchecked';
    message: string;
  }
  let verdict = $state.raw<Verdict | null>(null);
  /** The code last typed, whose check is waiting or under way. */
  let asked = $state<string | null>(null);

  const shown = $derived(verdict?.source === source ? verdict : null);
  const checking = $derived(asked === source && !shown);

  let timer: ReturnType<typeof setTimeout> | undefined;
  onDestroy(() => clearTimeout(timer));

  function typed(code: string) {
    asked = code;
    clearTimeout(timer);
    timer = setTimeout(() => void check(code), 500);
  }

  async function check(code: string) {
    const { data, error } = await adminApi.POST('/api/v1/admin/transforms/programs/actions/validate', { body: { source: code } });
    // Other code was typed meanwhile: its own check answers.
    if (code !== asked) return;
    if (error) verdict = { source: code, result: 'unchecked', message: extractError(error) };
    else verdict = { source: code, result: data.valid ? 'valid' : 'refused', message: data.error ?? m.common_unknown_error() };
  }
</script>

<section class="card p-5">
  <div class="mb-2 flex items-center justify-between gap-3">
    <h2 class="text-sm font-semibold text-(--text-primary)">{m.transform_source()}</h2>
    <span role="status" class="flex items-center gap-1 text-xs text-(--text-secondary)">
      {#if checking}
        {m.transform_checking()}
      {:else if shown?.result === 'valid'}
        <Icon name="check" size="xs" tone="success" />{m.transform_valid()}
      {/if}
    </span>
  </div>
  <TextArea mono rows={20} bind:value={source} oninput={(e) => typed(e.currentTarget.value)} spellcheck={false} aria-label={m.transform_source()} />
  {#if shown?.result === 'refused'}
    <FormError message={shown.message} class="mt-2" />
  {:else if shown?.result === 'unchecked'}
    <FormError severity="warning" message={m.transform_unchecked({ reason: shown.message })} class="mt-2" />
  {/if}
  <p class="mt-2 text-xs text-(--text-tertiary)">{m.transform_save_note()}</p>
</section>
