<script lang="ts">
  /** Error panel shared by the OAuth consent pages: message + optional
   *  machine-readable code. */
  import Callout from '#lib/components/Callout.svelte';
  import { m } from '#lib/paraglide/messages.js';
  let { error, errorCode }: { error: string; errorCode?: string } = $props();
</script>

{#snippet code()}{m.portal_comp_code_label({ code: errorCode ?? '' })}{/snippet}

<Callout severity="error" title={error} children={errorCode ? code : undefined} />
